//! A test world: the tunnel, and a second TCP/IP stack that plays the
//! operating system and its applications. Packets one side sends are
//! handed to the other, with no operating system support at all.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fsp_tunnel::{Config, Event, FlowId, Tunnel};
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, IpRepr, Ipv4Packet, Ipv6Packet, UdpPacket,
    UdpRepr,
};

/// The address of the operating system's end of the tunnel interface.
pub const OS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// The same, for IPv6.
pub const OS_V6: Ipv6Addr = Ipv6Addr::new(0xfd8f, 0x5e3a, 0x91c4, 0, 0, 0, 0, 2);

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

/// The operating system's side of the tunnel interface.
pub struct Pipe {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

pub struct RxToken(Vec<u8>);
pub struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl smoltcp::phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl smoltcp::phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Pipe {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(RxToken, TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((RxToken(packet), TxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<TxToken<'_>> {
        Some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// A parsed DNS response.
#[derive(Debug, PartialEq, Eq)]
pub struct DnsReply {
    pub rcode: u8,
    pub answers: Vec<IpAddr>,
    pub ttl: Option<u32>,
}

pub struct World {
    pub tunnel: Tunnel,
    pub config: Config,
    iface: Interface,
    pipe: Pipe,
    pub sockets: SocketSet<'static>,
    /// Virtual time, in microseconds.
    pub now: u64,
    /// Every event the tunnel has reported, in order.
    pub events: Vec<Event>,
    /// Packets from the tunnel that are not TCP, which the test inspects
    /// itself.
    pub stray: Vec<Vec<u8>>,
    /// Packets lost per thousand, in each direction.
    pub loss_per_mille: u64,
    pub lost: u64,
    /// A running hash of every packet and event the tunnel has produced.
    pub transcript: u64,
    rng: u64,
    next_port: u16,
    next_dns_id: u16,
}

impl World {
    pub fn new(config: Config) -> Self {
        let mut pipe = Pipe {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: config.mtu,
        };
        let mut iface = Interface::new(
            smoltcp::iface::Config::new(HardwareAddress::Ip),
            &mut pipe,
            Instant::ZERO,
        );
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(OS_V4.into(), 15)).unwrap();
            addrs.push(IpCidr::new(OS_V6.into(), 48)).unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(config.dns_address_v4)
            .unwrap();
        iface
            .routes_mut()
            .add_default_ipv6_route(config.dns_address_v6)
            .unwrap();
        Self {
            tunnel: Tunnel::new(config.clone()).unwrap(),
            config,
            iface,
            pipe,
            sockets: SocketSet::new(Vec::new()),
            now: 1_000_000,
            events: Vec::new(),
            stray: Vec::new(),
            loss_per_mille: 0,
            lost: 0,
            transcript: 0xcbf2_9ce4_8422_2325,
            rng: 0x9e37_79b9_7f4a_7c15,
            next_port: 40_000,
            next_dns_id: 1,
        }
    }

    fn note(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.transcript = (self.transcript ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn lose(&mut self) -> bool {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        let lose = self.rng % 1000 < self.loss_per_mille;
        self.lost += u64::from(lose);
        lose
    }

    /// One round: the operating system runs, its packets go to the
    /// tunnel, the tunnel runs, its packets go back, and time passes.
    pub fn step(&mut self) {
        let now = Instant::from_micros(self.now as i64);
        // Packets the operating system has yet to read count as movement.
        let mut moved = !self.pipe.rx.is_empty();
        self.iface.poll(now, &mut self.pipe, &mut self.sockets);
        while let Some(packet) = self.pipe.tx.pop_front() {
            moved = true;
            if !self.lose() {
                self.tunnel.handle_packet(&packet, self.now);
            }
        }
        self.tunnel.tick(self.now);
        moved |= self.drain();

        // With packets moving, time passes slowly. With none, skip to
        // the next timer on either side.
        self.now += if moved {
            100
        } else {
            let tunnel = self.tunnel.next_tick(self.now);
            let os = self
                .iface
                .poll_at(now, &self.sockets)
                .map(|at| at.total_micros() as u64);
            let next = match (tunnel, os) {
                (Some(a), Some(b)) => a.min(b),
                (a, b) => a.or(b).unwrap_or(u64::MAX),
            };
            next.saturating_sub(self.now).clamp(1_000, 1_000_000)
        };
    }

    /// Moves everything the tunnel has ready to where it goes. Returns
    /// whether there was any packet.
    pub fn drain(&mut self) -> bool {
        let mut moved = false;
        while let Some(packet) = self.tunnel.poll_packet() {
            moved = true;
            assert!(packet.len() <= self.config.mtu, "packet over the MTU");
            self.note(&packet);
            if protocol(&packet) == IpProtocol::Tcp {
                if !self.lose() {
                    self.pipe.rx.push_back(packet);
                }
            } else {
                self.stray.push(packet);
            }
        }
        while let Some(event) = self.tunnel.poll_event() {
            self.note(format!("{event:?}").as_bytes());
            self.events.push(event);
        }
        moved
    }

    /// Runs the operating system's stack and returns the packets it would
    /// send, without delivering them.
    pub fn capture_from_os(&mut self) -> Vec<Vec<u8>> {
        let now = Instant::from_micros(self.now as i64);
        self.iface.poll(now, &mut self.pipe, &mut self.sockets);
        self.pipe.tx.drain(..).collect()
    }

    /// Steps until `done` says so. Panics if that takes too long.
    pub fn run_until(&mut self, what: &str, mut done: impl FnMut(&mut World) -> bool) {
        for _ in 0..200_000 {
            if done(self) {
                return;
            }
            self.step();
        }
        panic!("never happened: {what}");
    }

    /// Steps a fixed number of rounds.
    pub fn run(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.step();
        }
    }

    /// Hands one packet to the tunnel and returns the non-TCP packets it
    /// sends in answer.
    pub fn inject(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
        let before = self.stray.len();
        self.tunnel.handle_packet(packet, self.now);
        self.drain();
        self.stray.split_off(before)
    }

    /// Sends a DNS query for `name` to the tunnel's DNS address of the
    /// given family and returns the reply, if there is one.
    pub fn query(&mut self, name: &str, qtype: u16, v6: bool) -> Option<DnsReply> {
        let id = self.next_dns_id;
        self.next_dns_id += 1;
        let query = dns_query(id, name, qtype);
        let (src, dst): (IpAddress, IpAddress) = if v6 {
            (OS_V6.into(), self.config.dns_address_v6.into())
        } else {
            (OS_V4.into(), self.config.dns_address_v4.into())
        };
        let replies = self.inject(&udp_packet(src, 5353, dst, 53, &query));
        assert!(replies.len() <= 1);
        let reply = replies.into_iter().next()?;
        let (from, from_port, to, to_port, payload) = parse_udp(&reply);
        assert_eq!((from, from_port, to, to_port), (dst, 53, src, 5353));
        assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), id);
        // The question comes back unchanged.
        assert_eq!(&payload[12..query.len()], &query[12..]);
        Some(parse_dns_reply(&payload, query.len()))
    }

    /// The synthetic IPv4 address for `name`.
    pub fn resolve(&mut self, name: &str) -> IpAddr {
        let reply = self.query(name, TYPE_A, false).expect("a DNS reply");
        assert_eq!(reply.rcode, 0);
        reply.answers[0]
    }

    /// Starts a TCP connection from an application.
    pub fn connect(&mut self, addr: IpAddr, port: u16) -> SocketHandle {
        self.connect_with_buffers(addr, port, 65_535, 65_535)
    }

    pub fn connect_with_buffers(
        &mut self,
        addr: IpAddr,
        port: u16,
        rx: usize,
        tx: usize,
    ) -> SocketHandle {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; rx]),
            tcp::SocketBuffer::new(vec![0; tx]),
        );
        self.next_port += 1;
        socket
            .connect(
                self.iface.context(),
                (IpAddress::from(addr), port),
                self.next_port,
            )
            .unwrap();
        self.sockets.add(socket)
    }

    pub fn socket(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(handle)
    }

    /// Resolves `name`, connects to it, sends a ClientHello for it, and
    /// waits for the tunnel to report the flow. Returns the application's
    /// socket, the flow, and the ClientHello that was sent.
    pub fn open(&mut self, name: &str, port: u16) -> (SocketHandle, FlowId, Vec<u8>) {
        let addr = self.resolve(name);
        self.open_at(addr, name, port)
    }

    pub fn open_at(
        &mut self,
        addr: IpAddr,
        name: &str,
        port: u16,
    ) -> (SocketHandle, FlowId, Vec<u8>) {
        let handle = self.connect(addr, port);
        self.run_until("connect", |w| w.socket(handle).may_send());
        let hello = client_hello(Some(name));
        assert_eq!(self.socket(handle).send_slice(&hello).unwrap(), hello.len());
        let seen = self.events.len();
        self.run_until("flow opened", |w| {
            w.events[seen..]
                .iter()
                .any(|e| matches!(e, Event::FlowOpened { .. }))
        });
        let flow = self.events[seen..]
            .iter()
            .find_map(|e| match e {
                Event::FlowOpened {
                    flow,
                    host,
                    port: p,
                } => {
                    assert_eq!((host.as_str(), *p), (name.to_lowercase().as_str(), port));
                    Some(*flow)
                }
                _ => None,
            })
            .unwrap();
        (handle, flow, hello)
    }

    /// Everything the embedder can take from a flow now.
    pub fn recv_all(&mut self, flow: FlowId) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = self.tunnel.flow_recv(flow, &mut buf);
            out.extend_from_slice(&buf[..n]);
            if n < buf.len() {
                return out;
            }
        }
    }

    /// Everything the application can read from a socket now.
    pub fn app_read(&mut self, handle: SocketHandle) -> Vec<u8> {
        let mut out = Vec::new();
        let socket = self.socket(handle);
        while socket.can_recv() {
            socket
                .recv(|held| {
                    out.extend_from_slice(held);
                    (held.len(), ())
                })
                .unwrap();
        }
        out
    }

    /// Whether an event for `flow` matching `pick` has been reported.
    pub fn saw(&self, pick: impl Fn(&Event) -> bool) -> bool {
        self.events.iter().any(pick)
    }

    /// Sends `up` from the application and `down` from the embedder at
    /// the same time, and checks both arrive whole.
    pub fn exchange(&mut self, handle: SocketHandle, flow: FlowId, up: &[u8], down: &[u8]) {
        let (mut up_sent, mut down_sent) = (0, 0);
        let (mut up_got, mut down_got) = (Vec::new(), Vec::new());
        self.run_until("exchange", |w| {
            let socket = w.socket(handle);
            if up_sent < up.len() && socket.can_send() {
                up_sent += socket.send_slice(&up[up_sent..]).unwrap();
            }
            down_got.extend(w.app_read(handle));
            let chunk = &down[down_sent..down.len().min(down_sent + 8192)];
            down_sent += w.tunnel.flow_send(flow, chunk);
            up_got.extend(w.recv_all(flow));
            up_got.len() == up.len() && down_got.len() == down.len()
        });
        assert!(up_got == up, "bytes from the application were changed");
        assert!(down_got == down, "bytes to the application were changed");
    }
}

/// Bytes with no pattern a wrong offset could reproduce.
pub fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// The transport protocol of an IP packet.
pub fn protocol(packet: &[u8]) -> IpProtocol {
    match packet[0] >> 4 {
        4 => Ipv4Packet::new_checked(packet).unwrap().next_header(),
        _ => Ipv6Packet::new_checked(packet).unwrap().next_header(),
    }
}

/// The payload of an IP packet, with its addresses.
pub fn ip_payload(packet: &[u8]) -> (IpAddress, IpAddress, &[u8]) {
    match packet[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).unwrap();
            assert!(ip.verify_checksum());
            (ip.src_addr().into(), ip.dst_addr().into(), ip.payload())
        }
        _ => {
            let ip = Ipv6Packet::new_checked(packet).unwrap();
            (ip.src_addr().into(), ip.dst_addr().into(), ip.payload())
        }
    }
}

/// Builds an IP packet around `payload`.
pub fn ip_packet(src: IpAddress, dst: IpAddress, protocol: IpProtocol, payload: &[u8]) -> Vec<u8> {
    let ip = IpRepr::new(src, dst, protocol, payload.len(), 64);
    let mut out = vec![0; ip.buffer_len()];
    ip.emit(&mut out, &ChecksumCapabilities::default());
    out[ip.header_len()..].copy_from_slice(payload);
    out
}

/// Builds a UDP datagram in an IP packet.
pub fn udp_packet(
    src: IpAddress,
    src_port: u16,
    dst: IpAddress,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let repr = UdpRepr { src_port, dst_port };
    let mut udp = vec![0; repr.header_len() + payload.len()];
    repr.emit(
        &mut UdpPacket::new_unchecked(&mut udp[..]),
        &src,
        &dst,
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    ip_packet(src, dst, IpProtocol::Udp, &udp)
}

/// Takes a UDP packet apart, verifying its checksums.
pub fn parse_udp(packet: &[u8]) -> (IpAddress, u16, IpAddress, u16, Vec<u8>) {
    assert_eq!(protocol(packet), IpProtocol::Udp);
    let (src, dst, payload) = ip_payload(packet);
    let udp = UdpPacket::new_checked(payload).unwrap();
    let repr = UdpRepr::parse(&udp, &src, &dst, &ChecksumCapabilities::default()).unwrap();
    (
        src,
        repr.src_port,
        dst,
        repr.dst_port,
        udp.payload().to_vec(),
    )
}

/// A DNS query with one question and recursion desired.
pub fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        q.push(u8::try_from(label.len()).unwrap());
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

fn parse_dns_reply(reply: &[u8], question_end: usize) -> DnsReply {
    let flags = u16::from_be_bytes([reply[2], reply[3]]);
    assert!(flags & 0x8000 != 0, "not a response");
    assert_eq!(&reply[4..6], &[0, 1]);
    let count = u16::from_be_bytes([reply[6], reply[7]]);
    assert_eq!(&reply[8..12], &[0; 4]);
    let mut at = question_end;
    let mut answers = Vec::new();
    let mut ttl = None;
    for _ in 0..count {
        assert_eq!(&reply[at..at + 2], &[0xc0, 0x0c]);
        let kind = u16::from_be_bytes([reply[at + 2], reply[at + 3]]);
        assert_eq!(&reply[at + 4..at + 6], &[0, 1]);
        ttl = Some(u32::from_be_bytes(
            reply[at + 6..at + 10].try_into().unwrap(),
        ));
        let len = usize::from(u16::from_be_bytes([reply[at + 10], reply[at + 11]]));
        let data = &reply[at + 12..at + 12 + len];
        answers.push(match kind {
            TYPE_A => IpAddr::V4(<[u8; 4]>::try_from(data).unwrap().into()),
            TYPE_AAAA => IpAddr::V6(<[u8; 16]>::try_from(data).unwrap().into()),
            other => panic!("unexpected answer type {other}"),
        });
        at += 12 + len;
    }
    assert_eq!(at, reply.len(), "bytes after the answers");
    DnsReply {
        rcode: (flags & 0xf) as u8,
        answers,
        ttl,
    }
}

/// A TLS 1.3 ClientHello as a browser would send it, built by hand: one
/// record, with a session identifier, several cipher suites, and the
/// extensions a real client includes, among them a key share. `sni` is
/// the server name, or `None` to leave the extension out.
pub fn client_hello(sni: Option<&str>) -> Vec<u8> {
    fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut e = kind.to_be_bytes().to_vec();
        e.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        e.extend_from_slice(data);
        e
    }

    let mut extensions = Vec::new();
    if let Some(name) = sni {
        let len = u16::try_from(name.len()).unwrap();
        let mut list = (len + 3).to_be_bytes().to_vec();
        list.push(0);
        list.extend_from_slice(&len.to_be_bytes());
        list.extend_from_slice(name.as_bytes());
        extensions.extend(extension(0, &list));
    }
    // supported_groups: x25519, secp256r1.
    extensions.extend(extension(10, &[0, 4, 0, 0x1d, 0, 0x17]));
    // signature_algorithms.
    extensions.extend(extension(13, &[0, 4, 4, 3, 8, 4]));
    // ALPN: h2, http/1.1.
    extensions.extend(extension(16, b"\x00\x0c\x02h2\x08http/1.1"));
    // supported_versions: TLS 1.3, TLS 1.2.
    extensions.extend(extension(43, &[4, 3, 4, 3, 3]));
    // key_share: one x25519 share.
    let mut share = vec![0, 36, 0, 0x1d, 0, 32];
    share.extend(noise(32, 7));
    extensions.extend(extension(51, &share));

    let mut body = vec![3, 3];
    body.extend(noise(32, 1));
    body.push(32);
    body.extend(noise(32, 2));
    body.extend_from_slice(&[0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend(extensions);

    let mut message = vec![1];
    message.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    message.extend(body);

    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
    record.extend(message);
    record
}
