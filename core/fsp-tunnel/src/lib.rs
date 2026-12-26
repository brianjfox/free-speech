//! The tunnel core: what stands between an operating system's packet
//! tunnel and the protocol's streams (PRD TUN-2 through TUN-5).
//!
//! The operating system hands a VPN raw IP packets. The protocol carries
//! something much narrower: TLS connections to named hosts, each as one
//! stream of bytes. [`Tunnel`] turns the first into the second:
//!
//! - It answers DNS queries itself, giving every host name a synthetic
//!   address, so that a later connection to that address can be traced
//!   back to the name. No query leaves the device.
//! - It terminates TCP in a user-space TCP/IP stack (the `smoltcp` crate),
//!   checks that a flow begins with a TLS ClientHello for the name its
//!   address stands for, and only then reports the flow to the embedder as
//!   opened, with its host name and port.
//! - It drops what cannot be carried, tells QUIC clients so at once, and
//!   keeps a record of what it dropped and why.
//!
//! # No input or output
//!
//! The tunnel opens no socket, starts no thread, and reads no clock
//! (`ARCHITECTURE.md`, Section 5). Packets come in through
//! [`Tunnel::handle_packet`] and go out through [`Tunnel::poll_packet`];
//! the time is an argument, in microseconds on any steady clock; the
//! embedder calls [`Tunnel::tick`] no later than [`Tunnel::next_tick`]
//! says. The same sequence of calls always gives the same results.
//!
//! The tunnel never logs, and nothing about destinations leaves it except
//! through its own interface: events, and [`Tunnel::report`] (PRD PRV-3).
//!
//! # Driving it
//!
//! After any call, drain [`Tunnel::poll_packet`] and [`Tunnel::poll_event`]
//! until each returns `None`. A flow's life, as the embedder sees it:
//!
//! 1. [`Event::FlowOpened`] gives the host and port. Start connecting.
//! 2. [`Event::FlowReadable`] says the application's bytes are waiting;
//!    take them with [`Tunnel::flow_recv`]. The first bytes are the
//!    ClientHello the tunnel has already examined.
//! 3. Once the far side is connected, call [`Tunnel::flow_connected`] and
//!    pass its bytes to [`Tunnel::flow_send`].
//! 4. The flow ends once, from one side: either the tunnel reports
//!    [`Event::FlowClosed`], or the embedder calls [`Tunnel::flow_end`].
//!    The protocol's streams cannot be closed in one direction only, so
//!    neither can a flow. After either, the [`FlowId`] means nothing:
//!    calls with it do nothing and no event names it.
//!
//! # Bounds
//!
//! The tunnel runs inside an iPhone network extension with a hard memory
//! limit, so everything it holds is bounded by [`Config`]:
//!
//! | What | Bound | With the defaults |
//! |---|---|---|
//! | Flow buffers | `max_flows` × (`flow_recv_buffer` + `flow_send_buffer`) | 12 MiB |
//! | Packets waiting for the OS | `packets_out_max` × `mtu` | 384 kB |
//! | Name table | `names_max` entries of at most 253 bytes of name plus about 250 bytes of bookkeeping | about 2 MB, typically a quarter of that |
//! | Events waiting | four per flow | a few kB |
//! | Recent drops | `recent_drops_max` entries | a few kB |
//!
//! Flow buffers are allocated when a flow's first packet arrives and freed
//! when the flow is gone, so the first line is reached only with
//! `max_flows` flows open at once.

mod dns;
mod names;
mod packet;
mod report;
mod tls;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fsp_wire::hostname::HostName;
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpProtocol, TcpPacket};

use names::{NameId, Names};
use report::Recorder;
pub use report::{Counters, Dropped, Reason, Report};
use tls::Sniff;

/// The port DNS queries are sent to.
const DNS_PORT: u16 = 53;
/// The port QUIC is refused on. HTTP/3 is the QUIC traffic that has a TCP
/// equivalent to fall back to, and it uses this port.
const QUIC_PORT: u16 = 443;
/// The most passes [`Tunnel`] makes over the stack in one call before it
/// leaves the rest for the next call. Each pass is bounded work.
const PASSES_MAX: usize = 4;

/// A range of IPv4 addresses, as an address and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Range {
    /// Any address in the range.
    pub address: Ipv4Addr,
    /// The number of leading bits every address in the range shares.
    pub prefix_len: u8,
}

/// A range of IPv6 addresses, as an address and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Range {
    /// Any address in the range.
    pub address: Ipv6Addr,
    /// The number of leading bits every address in the range shares.
    pub prefix_len: u8,
}

/// The tunnel's settings and bounds.
///
/// The embedder must configure the operating system's tunnel interface to
/// agree: the same MTU, `dns_address_v4` and `dns_address_v6` as its DNS
/// servers, and routes that send at least those two addresses and both
/// synthetic ranges into the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The largest IP packet the tunnel sends, in bytes. Must equal the
    /// MTU of the operating system's tunnel interface. Default 1500.
    pub mtu: usize,
    /// The IPv4 address the tunnel answers DNS queries at. It is also the
    /// only IPv4 address that answers an ICMP echo. Default 198.18.0.1,
    /// from the range reserved for testing between networks (RFC 2544),
    /// which no host on the Internet uses.
    pub dns_address_v4: Ipv4Addr,
    /// The IPv6 address the tunnel answers DNS queries at. Default
    /// `fd8f:5e3a:91c4::1`, a unique local address.
    pub dns_address_v6: Ipv6Addr,
    /// The range A queries are answered from. Default 198.19.0.0/16, the
    /// other half of the RFC 2544 range, so that the operating system's
    /// interface can be given an address such as 198.18.0.2 with no risk
    /// of it being handed out.
    pub synthetic_v4: Ipv4Range,
    /// The range AAAA queries are answered from. Default
    /// `fd8f:5e3a:91c4:1::/64`.
    pub synthetic_v6: Ipv6Range,
    /// The time to live on DNS answers, in seconds. Default 30: short, so
    /// that the operating system asks again and keeps the names it is
    /// using recent in the table, and so that addresses cached from before
    /// a restart of the tunnel do not last.
    pub dns_ttl_secs: u32,
    /// Whether a flow must begin with a TLS ClientHello naming the host
    /// its address stands for (PRD TUN-5). Default true. With false, a
    /// flow is opened as soon as its TCP handshake completes, whatever it
    /// carries; that exists for testing against a server that does not
    /// speak TLS.
    pub require_tls: bool,
    /// Whether a flow to an address that is not synthetic is accepted and
    /// named by the server name in its ClientHello (PRD TUN-4). Default
    /// false: such a flow is refused and recorded. Has no effect unless
    /// `require_tls` is set, because there is then no name to read.
    pub sni_for_unmapped: bool,
    /// Whether AAAA queries are answered with synthetic IPv6 addresses.
    /// Default true. Turn it off where the operating system routes only
    /// IPv4 into the tunnel: an application given an IPv6 address would
    /// otherwise try it first and wait for it to fail. AAAA queries then
    /// get "no such record".
    pub answer_aaaa: bool,
    /// Whether checksums on packets from the operating system are
    /// verified. Default true. Some systems leave checksums on local
    /// packets for hardware that a tunnel does not have; turn this off
    /// there.
    pub verify_checksums: bool,
    /// The most TCP flows at once, counting flows still being checked and
    /// flows finishing their close. A connection attempt beyond this is
    /// reset, not queued. Default 256.
    pub max_flows: usize,
    /// The most host names in the synthetic address table. Default 4096.
    pub names_max: usize,
    /// Bytes held per flow from the application, waiting for
    /// [`Tunnel::flow_recv`]. This is also the largest TCP receive window
    /// the tunnel offers. Default 16 KiB: the operating system is a few
    /// microseconds away, so a small window costs little throughput.
    pub flow_recv_buffer: usize,
    /// Bytes held per flow toward the application, not yet acknowledged
    /// by it. Default 32 KiB.
    pub flow_send_buffer: usize,
    /// The most bytes read while waiting for a complete ClientHello.
    /// Never more than `flow_recv_buffer`. Default 16 KiB; a ClientHello
    /// with post-quantum key shares is about 2 kB.
    pub hello_max_bytes: usize,
    /// How long after a flow's first packet a complete ClientHello may
    /// take to arrive, in microseconds. Default 10 seconds. A TLS client
    /// sends its ClientHello at once; a protocol in which the server
    /// speaks first never sends one.
    pub hello_timeout_micros: u64,
    /// After the far side has closed, how long the application may go
    /// without accepting any of the bytes still held for it, or without
    /// closing its own side, before the flow is reset, in microseconds.
    /// Default 10 seconds.
    pub linger_micros: u64,
    /// The interval between keep-alive probes on an idle flow, in
    /// microseconds, or `None` for no probes. Default 30 seconds. Probes
    /// go only to the local operating system. They exist to free the slot
    /// of a flow whose application vanished without a FIN or RST reaching
    /// the tunnel.
    pub keep_alive_micros: Option<u64>,
    /// How long the application's side may stay silent while the tunnel
    /// is waiting for it (unacknowledged data or a keep-alive probe)
    /// before the flow is reset, in microseconds. Default 100 seconds.
    pub tcp_timeout_micros: u64,
    /// The most packets waiting for [`Tunnel::poll_packet`]. When the
    /// queue is full, the stack stops sending and packets from the
    /// operating system are dropped until it is drained. Default 256.
    pub packets_out_max: usize,
    /// The most entries in [`Report::recent`]. Default 64.
    pub recent_drops_max: usize,
    /// Seed for the stack's initial TCP sequence numbers. The tunnel reads
    /// no randomness itself. The embedder should set a different value at
    /// each start. Default 0.
    pub random_seed: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mtu: 1500,
            dns_address_v4: Ipv4Addr::new(198, 18, 0, 1),
            dns_address_v6: Ipv6Addr::new(0xfd8f, 0x5e3a, 0x91c4, 0, 0, 0, 0, 1),
            synthetic_v4: Ipv4Range {
                address: Ipv4Addr::new(198, 19, 0, 0),
                prefix_len: 16,
            },
            synthetic_v6: Ipv6Range {
                address: Ipv6Addr::new(0xfd8f, 0x5e3a, 0x91c4, 1, 0, 0, 0, 0),
                prefix_len: 64,
            },
            dns_ttl_secs: 30,
            require_tls: true,
            sni_for_unmapped: false,
            answer_aaaa: true,
            verify_checksums: true,
            max_flows: 256,
            names_max: 4096,
            flow_recv_buffer: 16 * 1024,
            flow_send_buffer: 32 * 1024,
            hello_max_bytes: 16 * 1024,
            hello_timeout_micros: 10_000_000,
            linger_micros: 10_000_000,
            keep_alive_micros: Some(30_000_000),
            tcp_timeout_micros: 100_000_000,
            packets_out_max: 256,
            recent_drops_max: 64,
            random_seed: 0,
        }
    }
}

/// A [`Config`] the tunnel cannot run with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigError(&'static str);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tunnel configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    fn check(&self) -> Result<(), ConfigError> {
        let need = |ok: bool, what: &'static str| if ok { Ok(()) } else { Err(ConfigError(what)) };
        // 1280 is the least an IPv6 link may have.
        need(
            (1280..=65_535).contains(&self.mtu),
            "mtu must be between 1280 and 65535",
        )?;
        need(
            IpAddress::Ipv4(self.dns_address_v4).is_unicast()
                && IpAddress::Ipv6(self.dns_address_v6).is_unicast(),
            "DNS addresses must be unicast",
        )?;
        need(
            self.synthetic_v4.prefix_len <= 30 && self.synthetic_v6.prefix_len <= 126,
            "synthetic range too small",
        )?;
        need(self.max_flows >= 1, "max_flows must be at least 1")?;
        let names = self.names_max as u64;
        need(
            names >= 1
                && names <= Names::capacity(32 - u32::from(self.synthetic_v4.prefix_len))
                && names <= Names::capacity(128 - u32::from(self.synthetic_v6.prefix_len)),
            "names_max must be at least 1 and fit in both synthetic ranges",
        )?;
        need(
            (1024..=1 << 30).contains(&self.flow_recv_buffer)
                && (1024..=1 << 30).contains(&self.flow_send_buffer),
            "flow buffers must be between 1 KiB and 1 GiB",
        )?;
        need(
            !self.require_tls || self.hello_max_bytes >= 512,
            "hello_max_bytes must be at least 512",
        )?;
        need(
            self.packets_out_max >= 4,
            "packets_out_max must be at least 4",
        )?;
        need(
            self.keep_alive_micros
                .is_none_or(|k| k > 0 && k < self.tcp_timeout_micros),
            "keep_alive_micros must be positive and less than tcp_timeout_micros",
        )?;
        Ok(())
    }
}

/// The tunnel's name for a TCP flow. Never reused within one [`Tunnel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowId(pub u64);

/// Something the embedder must act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// An application opened a connection that the protocol can carry.
    /// The embedder should open a stream to `host` and `port`.
    FlowOpened {
        /// The flow.
        flow: FlowId,
        /// The host name, in the protocol's form: lowercase, no trailing
        /// dot.
        host: String,
        /// The TCP port.
        port: u16,
    },
    /// Bytes from the application are waiting for [`Tunnel::flow_recv`].
    ///
    /// Reported when bytes arrive for a flow that held none. It is not
    /// repeated while bytes remain, so read until `flow_recv` leaves the
    /// flow empty (returns fewer bytes than the buffer could take), or
    /// come back for the rest unprompted.
    FlowReadable {
        /// The flow.
        flow: FlowId,
    },
    /// [`Tunnel::flow_send`] took fewer bytes than it was given, or the
    /// flow was not yet connected, and there is room now.
    FlowWritable {
        /// The flow.
        flow: FlowId,
    },
    /// The application closed or reset its connection, and every byte it
    /// sent before closing has been taken with [`Tunnel::flow_recv`]. The
    /// flow is over: the embedder should end its stream, and must not use
    /// the [`FlowId`] again.
    ///
    /// After a close, bytes already given to [`Tunnel::flow_send`] are
    /// still delivered to the application. Bytes the far side sends later
    /// are lost, because a stream of the protocol cannot stay open in one
    /// direction. After a reset, nothing more is delivered.
    FlowClosed {
        /// The flow.
        flow: FlowId,
    },
}

impl Event {
    /// The flow the event is about.
    pub fn flow(&self) -> FlowId {
        match *self {
            Event::FlowOpened { flow, .. }
            | Event::FlowReadable { flow }
            | Event::FlowWritable { flow }
            | Event::FlowClosed { flow } => flow,
        }
    }
}

/// How the far side of a flow ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The far side closed its connection. Bytes already given to
    /// [`Tunnel::flow_send`] are delivered, then the application sees a
    /// normal close.
    Closed,
    /// The far side reset its connection. The application sees a reset.
    /// Nothing is recorded: this is an ordinary end of a carried flow.
    Reset,
    /// The proxy refused to connect to this host or port. The application
    /// sees a reset, and the flow is recorded as [`Reason::Refused`].
    Refused,
    /// The connection could not be made, or the stream carrying it broke.
    /// The application sees a reset, and the flow is recorded as
    /// [`Reason::Failed`].
    Failed,
}

/// Where a flow is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The TCP handshake is in progress or the ClientHello is awaited.
    /// The embedder has not heard of the flow.
    Checking,
    /// The embedder was told of the flow and it has not ended.
    Open,
    /// The flow has ended for the embedder and the TCP connection is
    /// being closed in order.
    Closing,
    /// The connection was reset. The flow stays only until the stack has
    /// sent the reset.
    Dead,
}

/// Source address and port, destination address and port.
type FlowKey = (IpAddress, u16, IpAddress, u16);

struct Flow {
    handle: SocketHandle,
    key: FlowKey,
    /// The name table entry the destination address stands for. `None`
    /// only for a flow accepted under [`Config::sni_for_unmapped`].
    name: Option<NameId>,
    phase: Phase,
    /// While checking: when to give up on the ClientHello. While closing:
    /// when to give up on the application. Microseconds.
    deadline: u64,
    /// While closing: bytes not yet acknowledged when last looked at.
    unsent: usize,
    /// Whether [`Event::FlowReadable`] has been reported for the bytes
    /// now held.
    readable: bool,
    /// Whether the embedder is owed an [`Event::FlowWritable`].
    want_write: bool,
    /// Whether [`Tunnel::flow_connected`] has been called.
    connected: bool,
}

/// The packet queues the stack reads from and writes to.
struct Queue {
    /// The packet from the operating system being processed.
    rx: Option<Vec<u8>>,
    /// Packets for the operating system.
    tx: VecDeque<Vec<u8>>,
    tx_max: usize,
    /// Whether the stack wanted to send and found `tx` full.
    starved: bool,
    mtu: usize,
    checksums: ChecksumCapabilities,
}

struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl smoltcp::phy::RxToken for RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl smoltcp::phy::TxToken for TxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Queue {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(RxToken, TxToken<'_>)> {
        // The reply to a received packet may take the queue one past
        // `tx_max - 1`, never past `tx_max`: `handle_packet` takes no
        // packet while the queue is full.
        let packet = self.rx.take()?;
        Some((RxToken(packet), TxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<TxToken<'_>> {
        if self.tx.len() >= self.tx_max {
            self.starved = true;
            return None;
        }
        Some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = self.checksums.clone();
        caps
    }
}

/// The tunnel core. See the [crate documentation](crate).
pub struct Tunnel {
    config: Config,
    /// [`Config::hello_max_bytes`], held to the receive buffer's size.
    hello_max: usize,
    dns_v4: IpAddress,
    dns_v6: IpAddress,
    /// The latest time the embedder gave, in microseconds.
    now: u64,
    iface: Interface,
    queue: Queue,
    sockets: SocketSet<'static>,
    /// Flows in order of creation, so that events come out in an order
    /// that depends only on the calls made.
    flows: BTreeMap<FlowId, Flow>,
    by_key: HashMap<FlowKey, FlowId>,
    next_flow: u64,
    names: Names,
    events: VecDeque<Event>,
    recorder: Recorder,
    /// Whether something was done that the stack has not yet acted on.
    dirty: bool,
    /// When the stack or a flow next needs the clock, as of the last pass.
    wake: Option<u64>,
}

impl Tunnel {
    /// Creates a tunnel with no flows and an empty name table.
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        config.check()?;
        let mut checksums = ChecksumCapabilities::default();
        if !config.verify_checksums {
            // Still computed on what the tunnel sends.
            checksums.ipv4 = Checksum::Tx;
            checksums.tcp = Checksum::Tx;
            checksums.udp = Checksum::Tx;
            checksums.icmpv4 = Checksum::Tx;
            checksums.icmpv6 = Checksum::Tx;
        }
        let mut queue = Queue {
            rx: None,
            tx: VecDeque::new(),
            tx_max: config.packets_out_max,
            starved: false,
            mtu: config.mtu,
            checksums,
        };
        let mut iface_config = smoltcp::iface::Config::new(HardwareAddress::Ip);
        iface_config.random_seed = config.random_seed;
        let mut iface = Interface::new(iface_config, &mut queue, Instant::ZERO);
        // The stack accepts TCP to any address: every synthetic address is
        // "its own". Only TCP is ever passed to it.
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            // The stack holds two addresses by default, which is these.
            let _ = addrs.push(IpCidr::new(config.dns_address_v4.into(), 32));
            let _ = addrs.push(IpCidr::new(config.dns_address_v6.into(), 128));
        });
        let names = Names::new(
            config.names_max,
            (config.synthetic_v4.address, config.synthetic_v4.prefix_len),
            (config.synthetic_v6.address, config.synthetic_v6.prefix_len),
            [
                IpAddr::V4(config.dns_address_v4),
                IpAddr::V6(config.dns_address_v6),
            ],
        );
        Ok(Self {
            hello_max: config.hello_max_bytes.min(config.flow_recv_buffer),
            dns_v4: config.dns_address_v4.into(),
            dns_v6: config.dns_address_v6.into(),
            now: 0,
            iface,
            queue,
            sockets: SocketSet::new(Vec::new()),
            flows: BTreeMap::new(),
            by_key: HashMap::new(),
            next_flow: 0,
            names,
            events: VecDeque::new(),
            recorder: Recorder::new(config.recent_drops_max),
            dirty: false,
            wake: None,
            config,
        })
    }

    /// Takes one IP packet from the operating system: IPv4 or IPv6, with
    /// no link-layer header.
    ///
    /// `now_micros` is the time on a steady clock. Time that runs
    /// backward is treated as time standing still.
    pub fn handle_packet(&mut self, packet: &[u8], now_micros: u64) {
        self.advance(now_micros);
        if self.queue.tx.len() >= self.queue.tx_max {
            // Every packet may call for one in answer, and there is no
            // room for it. Dropping here is what a full link does.
            self.recorder.counters.queue_full += 1;
            return;
        }
        let Some(parsed) = packet::parse(packet, &self.queue.checksums) else {
            self.recorder.counters.ignored += 1;
            return;
        };
        match parsed.protocol {
            IpProtocol::Tcp => self.handle_tcp(packet, &parsed),
            IpProtocol::Udp => self.handle_udp(packet, &parsed),
            IpProtocol::Icmp | IpProtocol::Icmpv6 => {
                // An echo to the tunnel's own address costs one small
                // packet to answer, and lets a user see the tunnel is up.
                let reply = (parsed.dst == self.dns_v4 || parsed.dst == self.dns_v6)
                    .then(|| packet::echo_reply(&parsed, &self.queue.checksums))
                    .flatten()
                    .filter(|reply| reply.len() <= self.config.mtu);
                match reply {
                    Some(reply) => self.queue.tx.push_back(reply),
                    None => self.recorder.counters.ignored += 1,
                }
            }
            _ => self.recorder.counters.ignored += 1,
        }
    }

    /// Returns one IP packet for the operating system, if any is waiting.
    pub fn poll_packet(&mut self) -> Option<Vec<u8>> {
        self.settle();
        let packet = self.queue.tx.pop_front();
        // The stack stopped sending when the queue filled. Let it resume
        // once half the queue is free, rather than after every packet.
        if self.queue.starved && self.queue.tx.len() <= self.queue.tx_max / 2 {
            self.queue.starved = false;
            self.dirty = true;
        }
        packet
    }

    /// Returns one event, if any is waiting.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.settle();
        self.events.pop_front()
    }

    /// Lets time pass: retransmissions, keep-alive probes, and the
    /// tunnel's own timeouts happen here.
    pub fn tick(&mut self, now_micros: u64) {
        self.advance(now_micros);
        self.pump();
    }

    /// The time, in microseconds on the embedder's clock, by which
    /// [`Tunnel::tick`] should next be called, or `None` if nothing is
    /// waiting on the clock. A time not after `now_micros` means now.
    ///
    /// The answer holds until the next call that changes the tunnel; ask
    /// again after each batch of calls.
    pub fn next_tick(&self, now_micros: u64) -> Option<u64> {
        if self.dirty {
            return Some(now_micros);
        }
        self.wake
    }

    /// Tells the tunnel the far side of a flow is connected. Until then
    /// [`Tunnel::flow_send`] takes nothing.
    pub fn flow_connected(&mut self, flow: FlowId) {
        if let Some(f) = self.flows.get_mut(&flow)
            && f.phase == Phase::Open
        {
            f.connected = true;
            self.dirty = true;
        }
    }

    /// Passes bytes from the far side toward the application, and returns
    /// how many were taken.
    ///
    /// The tunnel takes only what fits in the flow's send buffer
    /// ([`Config::flow_send_buffer`]), which empties as the application
    /// acknowledges. When fewer bytes are taken than given, keep the rest
    /// and offer them again after [`Event::FlowWritable`].
    pub fn flow_send(&mut self, flow: FlowId, data: &[u8]) -> usize {
        let Some(f) = self.flows.get_mut(&flow) else {
            return 0;
        };
        if f.phase != Phase::Open {
            return 0;
        }
        let taken = if f.connected {
            let socket = self.sockets.get_mut::<tcp::Socket>(f.handle);
            socket.send_slice(data).unwrap_or(0)
        } else {
            0
        };
        if taken < data.len() {
            f.want_write = true;
        }
        self.dirty = true;
        taken
    }

    /// Copies bytes the application sent into `buf`, and returns how many.
    ///
    /// Bytes the embedder has not taken stay in the flow's receive buffer
    /// ([`Config::flow_recv_buffer`]). When it is full the TCP window
    /// offered to the application is zero, and the application's sender
    /// stops. Not reading is how the embedder slows a flow down.
    pub fn flow_recv(&mut self, flow: FlowId, buf: &mut [u8]) -> usize {
        let Some(f) = self.flows.get_mut(&flow) else {
            return 0;
        };
        if f.phase != Phase::Open {
            return 0;
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(f.handle);
        let taken = socket.recv_slice(buf).unwrap_or(0);
        if !socket.can_recv() {
            f.readable = false;
        }
        self.dirty = true;
        taken
    }

    /// Ends a flow because its far side ended. See [`End`] for what the
    /// application sees. No event is reported for the flow afterward.
    pub fn flow_end(&mut self, flow: FlowId, how: End) {
        let Some(f) = self.flows.get_mut(&flow) else {
            return;
        };
        if f.phase != Phase::Open {
            return;
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(f.handle);
        match how {
            End::Closed => {
                socket.close();
                f.phase = Phase::Closing;
                f.deadline = self.now.saturating_add(self.config.linger_micros);
                f.unsent = socket.send_queue();
            }
            End::Reset | End::Refused | End::Failed => {
                socket.abort();
                f.phase = Phase::Dead;
                let reason = match how {
                    End::Refused => Some(Reason::Refused),
                    End::Failed => Some(Reason::Failed),
                    _ => None,
                };
                if let Some(reason) = reason {
                    let host = f.name.and_then(|id| self.names.name(id));
                    self.recorder.record(reason, host, f.key.3, self.now);
                }
            }
        }
        self.events.retain(|event| event.flow() != flow);
        self.dirty = true;
    }

    /// The counters and the recent drops. Nothing in the report is
    /// written anywhere by the tunnel, and the embedder must keep it in
    /// memory only (PRD MAC-6, PRV-3).
    pub fn report(&self) -> Report {
        Report {
            counters: self.recorder.counters,
            recent: self.recorder.recent(),
            flows: self.flows.len(),
            names: self.names.len(),
        }
    }

    fn advance(&mut self, now_micros: u64) {
        self.now = self.now.max(now_micros.min(i64::MAX as u64));
    }

    fn settle(&mut self) {
        if self.dirty {
            self.pump();
        }
    }

    fn handle_udp(&mut self, packet: &[u8], parsed: &packet::Parsed<'_>) {
        let Some((src_port, dst_port, payload)) = packet::parse_udp(parsed, &self.queue.checksums)
        else {
            self.recorder.counters.ignored += 1;
            return;
        };
        if dst_port == DNS_PORT && (parsed.dst == self.dns_v4 || parsed.dst == self.dns_v6) {
            match self.answer_dns(payload) {
                Some(answer) => {
                    self.recorder.counters.dns_answered += 1;
                    self.queue.tx.push_back(packet::udp(
                        parsed.dst, DNS_PORT, parsed.src, src_port, &answer,
                    ));
                }
                None => self.recorder.counters.ignored += 1,
            }
            return;
        }
        let host = self
            .names
            .lookup(parsed.dst.into())
            .and_then(|id| self.names.name(id));
        if dst_port == QUIC_PORT {
            // A client that tries HTTP/3 waits for this or for its own
            // timer before it uses TCP. The answer makes that immediate.
            self.recorder.record(Reason::Quic, host, dst_port, self.now);
            if let Some(answer) = packet::port_unreachable(packet, parsed) {
                self.queue.tx.push_back(answer);
            }
        } else {
            self.recorder.record(Reason::Udp, host, dst_port, self.now);
        }
    }

    /// The response to a DNS query, or `None` if the query is malformed
    /// and gets none.
    fn answer_dns(&mut self, query: &[u8]) -> Option<Vec<u8>> {
        let question = dns::parse(query)?;
        let ttl = self.config.dns_ttl_secs;
        if !question.standard {
            return Some(dns::respond(query, &question, dns::RCODE_NOTIMP, ttl, None));
        }
        let wanted = match (question.qclass, question.qtype) {
            (dns::CLASS_IN, dns::TYPE_AAAA) if !self.config.answer_aaaa => None,
            (dns::CLASS_IN, dns::TYPE_A | dns::TYPE_AAAA) => question.host.as_deref(),
            // Every other type gets "no such record". That includes the
            // HTTPS and SVCB types, whose records could give a client a
            // real address, tell it to use QUIC, or carry keys for an
            // encrypted ClientHello whose visible name would not match.
            _ => None,
        };
        let Some(host) = wanted else {
            return Some(dns::respond(
                query,
                &question,
                dns::RCODE_NOERROR,
                ttl,
                None,
            ));
        };
        Some(match self.names.resolve(host) {
            Some((v4, _)) if question.qtype == dns::TYPE_A => dns::respond(
                query,
                &question,
                dns::RCODE_NOERROR,
                ttl,
                Some(&v4.octets()),
            ),
            Some((_, v6)) => dns::respond(
                query,
                &question,
                dns::RCODE_NOERROR,
                ttl,
                Some(&v6.octets()),
            ),
            // The table is full of names with open flows.
            None => dns::respond(query, &question, dns::RCODE_SERVFAIL, ttl, None),
        })
    }

    fn handle_tcp(&mut self, packet: &[u8], parsed: &packet::Parsed<'_>) {
        let Ok(segment) = TcpPacket::new_checked(parsed.payload) else {
            self.recorder.counters.ignored += 1;
            return;
        };
        let key = (
            parsed.src,
            segment.src_port(),
            parsed.dst,
            segment.dst_port(),
        );
        // A first SYN is the one moment a flow can be admitted: the stack
        // takes a connection only on a socket already listening for it,
        // so the socket is made here, before the stack sees the packet.
        // With no socket, the stack answers the SYN with a reset, which
        // is the refusal wanted in every case below.
        if segment.syn() && !segment.ack() && !segment.rst() && !self.by_key.contains_key(&key) {
            self.admit(key);
        }
        self.queue.rx = Some(packet.to_vec());
        self.pump();
        // The stack drops what it cannot parse without taking it.
        self.queue.rx = None;
    }

    /// Decides whether a new connection attempt gets a place in the flow
    /// table, and makes its socket if so.
    fn admit(&mut self, key: FlowKey) {
        let (_, _, dst, port) = key;
        let name = self.names.lookup(dst.into());
        let host = name.and_then(|id| self.names.name(id));
        let unmapped_allowed = self.config.sni_for_unmapped
            && self.config.require_tls
            && dst != self.dns_v4
            && dst != self.dns_v6;
        if name.is_none() && !unmapped_allowed {
            self.recorder
                .record(Reason::NoHostName, None, port, self.now);
            return;
        }
        if self.flows.len() >= self.config.max_flows {
            self.recorder
                .record(Reason::TooManyFlows, host, port, self.now);
            return;
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; self.config.flow_recv_buffer]),
            tcp::SocketBuffer::new(vec![0; self.config.flow_send_buffer]),
        );
        // Bytes toward the application are forwarded as they come from
        // the far side. Holding small pieces back to merge them would
        // only add delay on a link with no per-packet cost to speak of.
        socket.set_nagle_enabled(false);
        socket.set_keep_alive(self.config.keep_alive_micros.map(Duration::from_micros));
        socket.set_timeout(Some(Duration::from_micros(self.config.tcp_timeout_micros)));
        if socket.listen((dst, port)).is_err() {
            // Port zero.
            return;
        }
        let id = FlowId(self.next_flow);
        self.next_flow += 1;
        if let Some(name) = name {
            self.names.hold(name);
        }
        self.by_key.insert(key, id);
        self.flows.insert(
            id,
            Flow {
                handle: self.sockets.add(socket),
                key,
                name,
                phase: Phase::Checking,
                deadline: self.now.saturating_add(self.config.hello_timeout_micros),
                unsent: 0,
                readable: false,
                want_write: false,
                connected: false,
            },
        );
    }

    /// Runs the stack and then the flows until neither has more to do, or
    /// the bound on passes is reached.
    fn pump(&mut self) {
        self.dirty = false;
        let now = Instant::from_micros(self.now as i64);
        let mut passes = 0;
        loop {
            self.iface.poll(now, &mut self.queue, &mut self.sockets);
            if !self.scan() {
                break;
            }
            passes += 1;
            if passes == PASSES_MAX {
                self.dirty = true;
                break;
            }
        }

        let stack = self
            .iface
            .poll_at(now, &self.sockets)
            .map(|at| at.total_micros().max(0) as u64)
            // With the queue full the stack always wants to send at once,
            // and cannot until `poll_packet` makes room. That call marks
            // the tunnel dirty, so nothing is lost by not waking for it.
            .filter(|&at| !(self.queue.starved && at <= self.now));
        let flows = self
            .flows
            .values()
            .filter(|f| matches!(f.phase, Phase::Checking | Phase::Closing))
            .map(|f| f.deadline)
            .min();
        self.wake = match (stack, flows) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }

    /// Looks at every flow after the stack has run: reports what happened
    /// and moves flows along. Returns whether anything was done that the
    /// stack must act on.
    fn scan(&mut self) -> bool {
        let now = self.now;
        let Self {
            config,
            hello_max,
            flows,
            by_key,
            sockets,
            names,
            events,
            recorder,
            ..
        } = self;
        let mut again = false;
        let mut gone = Vec::new();

        for (&id, flow) in flows.iter_mut() {
            let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
            let port = flow.key.3;

            if flow.phase == Phase::Checking {
                match socket.state() {
                    // The stack did not take the SYN, or the application
                    // reset the connection before the handshake finished,
                    // which returns the socket to listening. Either way
                    // there is no connection.
                    tcp::State::Listen | tcp::State::Closed => {
                        socket.abort();
                        flow.phase = Phase::Dead;
                    }
                    tcp::State::SynReceived | tcp::State::SynSent => {
                        if now >= flow.deadline {
                            socket.abort();
                            flow.phase = Phase::Dead;
                            again = true;
                        }
                    }
                    state => {
                        let expected = flow.name.and_then(|n| names.name(n));
                        let verdict = if config.require_tls {
                            // Nothing has been taken from the buffer, so
                            // its contents are in one piece.
                            let held = socket.peek(*hello_max).unwrap_or(&[]);
                            match tls::sniff(held, *hello_max) {
                                Sniff::Hello { sni } => match (expected, sni) {
                                    (Some(name), Some(sni)) if name == sni => Ok(sni),
                                    (Some(_), _) => Err(Reason::TlsCheck),
                                    (None, Some(sni))
                                        if HostName::parse(sni.as_bytes()).is_ok() =>
                                    {
                                        Ok(sni)
                                    }
                                    (None, _) => Err(Reason::NoHostName),
                                },
                                Sniff::NotTls => Err(Reason::NotTls),
                                Sniff::NeedMore => {
                                    // No more can come if the application
                                    // has closed, the bound on bytes is
                                    // reached, or time is up.
                                    if state != tcp::State::Established
                                        || held.len() >= *hello_max
                                        || now >= flow.deadline
                                    {
                                        Err(Reason::NotTls)
                                    } else {
                                        continue;
                                    }
                                }
                            }
                        } else {
                            // Without the check every flow has a name:
                            // `admit` took it only for a synthetic address.
                            expected.map(str::to_string).ok_or(Reason::NoHostName)
                        };
                        match verdict {
                            Ok(host) => {
                                flow.phase = Phase::Open;
                                recorder.counters.flows_opened += 1;
                                events.push_back(Event::FlowOpened {
                                    flow: id,
                                    host,
                                    port,
                                });
                            }
                            Err(reason) => {
                                recorder.record(reason, expected, port, now);
                                socket.abort();
                                flow.phase = Phase::Dead;
                                again = true;
                            }
                        }
                    }
                }
            }

            if flow.phase == Phase::Open {
                if socket.state() == tcp::State::Closed {
                    // Reset by the application, or given up on by the
                    // stack after `tcp_timeout_micros` of silence.
                    events.push_back(Event::FlowClosed { flow: id });
                    flow.phase = Phase::Dead;
                } else if socket.can_recv() {
                    if !flow.readable {
                        flow.readable = true;
                        events.push_back(Event::FlowReadable { flow: id });
                    }
                } else if !socket.may_recv() {
                    // The application closed its side and everything it
                    // sent has been taken. Close the other side too.
                    events.push_back(Event::FlowClosed { flow: id });
                    socket.close();
                    flow.phase = Phase::Closing;
                    flow.deadline = now.saturating_add(config.linger_micros);
                    flow.unsent = socket.send_queue();
                    again = true;
                }
            }
            if flow.phase == Phase::Open && flow.want_write && flow.connected && socket.may_send() {
                // Wait for a useful amount of room, so that a slow reader
                // does not cause a stream of tiny writes.
                let room = socket.send_capacity() - socket.send_queue();
                if room >= socket.send_capacity() / 4 {
                    flow.want_write = false;
                    events.push_back(Event::FlowWritable { flow: id });
                }
            }

            if flow.phase == Phase::Closing {
                // Nobody will read what the application still sends.
                // Take it and discard it, so that the window stays open
                // and the application's own FIN can arrive.
                while socket.can_recv() {
                    if socket.recv(|held| (held.len(), ())).is_err() {
                        break;
                    }
                    again = true;
                }
                match socket.state() {
                    tcp::State::Closed => flow.phase = Phase::Dead,
                    // Both sides have closed. The stack would hold the
                    // socket ten seconds more in case its last ACK was
                    // lost; the buffers are worth more than that.
                    tcp::State::TimeWait => {
                        gone.push(id);
                        continue;
                    }
                    _ => {
                        let unsent = socket.send_queue();
                        if unsent < flow.unsent {
                            flow.unsent = unsent;
                            flow.deadline = now.saturating_add(config.linger_micros);
                        } else if now >= flow.deadline {
                            socket.abort();
                            flow.phase = Phase::Dead;
                            again = true;
                        }
                    }
                }
            }

            // An aborted socket keeps its peer's address until the reset
            // has been sent.
            if flow.phase == Phase::Dead
                && socket.state() == tcp::State::Closed
                && socket.remote_endpoint().is_none()
            {
                gone.push(id);
            }
        }

        for id in gone {
            if let Some(flow) = flows.remove(&id) {
                sockets.remove(flow.handle);
                by_key.remove(&flow.key);
                if let Some(name) = flow.name {
                    names.release(name);
                }
            }
        }
        again
    }
}
