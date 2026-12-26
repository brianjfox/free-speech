//! Between the packet tunnel and the client.
//!
//! The tunnel core ([`fsp_tunnel`]) turns the operating system's packets
//! into flows to named hosts. The client ([`crate::client`]) carries
//! connections to named hosts over its link. A [`Bridge`] holds the
//! tunnel core and presents each flow to the client as a local
//! connection, in the same terms the SOCKS front end uses.
//!
//! A bridge does no input or output of its own. Whatever owns the packet
//! device — a TUN device on Linux, a packet tunnel extension on a Mac or
//! an iPhone — hands it packets and takes packets from it.

use std::collections::HashMap;
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, TrySendError, channel,
    sync_channel,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fsp_tunnel::{Config, ConfigError, Counters, End, Event, FlowId, Report, Tunnel};
use fsp_wire::message::EndReason;

use crate::socks::{FromLocal, ToLocal};

/// Set in the number of every connection that comes from the tunnel, so
/// that none collides with a connection from the SOCKS front end.
const TUNNEL_IDS: u64 = 1 << 63;

/// Largest piece of a flow handed to the client at once.
const CHUNK: usize = 16 * 1024;

struct Carried {
    id: u64,
    to_client: SyncSender<Vec<u8>>,
    from_client: Receiver<ToLocal>,
    /// Read from the flow and not yet taken by the client.
    up: Option<Vec<u8>>,
    /// From the client and not yet taken by the flow, from `down_at` on.
    down: Vec<u8>,
    down_at: usize,
    /// Whether `down` is a piece the client is waiting to hear about.
    down_owed: bool,
    /// The far side closed: end the flow once `down` has gone.
    ending: bool,
    /// The application closed: forget the flow once `up` has gone.
    closed: bool,
}

/// The tunnel core, joined to a client.
pub struct Bridge {
    tunnel: Tunnel,
    flows: HashMap<FlowId, Carried>,
    events: Sender<FromLocal>,
    buffer: Vec<u8>,
}

impl Bridge {
    /// Makes a bridge that reports its flows on `events`, the channel a
    /// [`crate::client::Client`] reads.
    pub fn new(config: Config, events: Sender<FromLocal>) -> Result<Self, ConfigError> {
        Ok(Self {
            tunnel: Tunnel::new(config)?,
            flows: HashMap::new(),
            events,
            buffer: vec![0; CHUNK],
        })
    }

    /// Takes one IP packet from the operating system.
    pub fn packet_in(&mut self, packet: &[u8], now_micros: u64) {
        self.tunnel.handle_packet(packet, now_micros);
    }

    /// One IP packet for the operating system, if there is one.
    pub fn poll_packet(&mut self) -> Option<Vec<u8>> {
        self.tunnel.poll_packet()
    }

    /// Whether any flow is open. While one is, the client may have
    /// something for the bridge at any moment, and [`Bridge::pump`] must
    /// be called often.
    pub fn active(&self) -> bool {
        !self.flows.is_empty()
    }

    /// When the tunnel's timers next need [`Bridge::pump`], as a time on
    /// the same clock as `now_micros`.
    pub fn next_tick(&self, now_micros: u64) -> Option<u64> {
        self.tunnel.next_tick(now_micros)
    }

    /// What was carried and what was not. It names hosts, so it must not
    /// be logged or written anywhere.
    pub fn report(&self) -> Report {
        self.tunnel.report()
    }

    /// Moves everything that can move: timers, new and finished flows,
    /// and data each way. Call it after handing in packets, and take the
    /// packets it produces afterward.
    pub fn pump(&mut self, now_micros: u64) {
        self.tunnel.tick(now_micros);
        while let Some(event) = self.tunnel.poll_event() {
            match event {
                Event::FlowOpened { flow, host, port } => self.open(flow, host, port),
                Event::FlowClosed { flow } => {
                    if let Some(carried) = self.flows.get_mut(&flow) {
                        carried.closed = true;
                    }
                }
                // Every flow is tried on every pass, so there is nothing
                // to remember.
                Event::FlowReadable { .. } | Event::FlowWritable { .. } => {}
            }
        }

        let mut finished = Vec::new();
        for (&flow, carried) in &mut self.flows {
            if !carried.closed && Self::down(&mut self.tunnel, &self.events, flow, carried) {
                finished.push(flow);
                continue;
            }
            Self::up(&mut self.tunnel, &mut self.buffer, flow, carried);
            if carried.closed && carried.up.is_none() {
                finished.push(flow);
            }
        }
        for flow in finished {
            // Dropping the flow's channels is what tells the client that
            // the application is done.
            if let Some(carried) = self.flows.remove(&flow) {
                let _ = self.events.send(FromLocal::Gone { id: carried.id });
            }
        }
        // Sending toward the application may have made packets that are
        // due at once.
        self.tunnel.tick(now_micros);
    }

    fn open(&mut self, flow: FlowId, host: String, port: u16) {
        let (to_local, from_client) = channel();
        // A little slack and no more. When the client cannot send, the
        // bridge stops reading the flow, and the tunnel closes the
        // application's window.
        let (to_client, upstream) = sync_channel(4);
        let id = TUNNEL_IDS | flow.0;
        let opened = self.events.send(FromLocal::Open {
            id,
            host,
            port,
            to_local,
            upstream,
        });
        if opened.is_err() {
            // There is no client.
            self.tunnel.flow_end(flow, End::Failed);
            return;
        }
        self.flows.insert(
            flow,
            Carried {
                id,
                to_client,
                from_client,
                up: None,
                down: Vec::new(),
                down_at: 0,
                down_owed: false,
                ending: false,
                closed: false,
            },
        );
    }

    /// Moves what the client has sent into the flow. Returns whether the
    /// flow is finished.
    fn down(
        tunnel: &mut Tunnel,
        events: &Sender<FromLocal>,
        flow: FlowId,
        carried: &mut Carried,
    ) -> bool {
        loop {
            if carried.down_at < carried.down.len() {
                carried.down_at += tunnel.flow_send(flow, &carried.down[carried.down_at..]);
                if carried.down_at < carried.down.len() {
                    // The application is not reading fast enough.
                    return false;
                }
            }
            if carried.down_owed {
                // Only now may the client let the far side send more.
                carried.down_owed = false;
                carried.down.clear();
                carried.down_at = 0;
                let _ = events.send(FromLocal::Delivered { id: carried.id });
            }
            if carried.ending {
                tunnel.flow_end(flow, End::Closed);
                return true;
            }
            match carried.from_client.try_recv() {
                Ok(ToLocal::Connected) => tunnel.flow_connected(flow),
                Ok(ToLocal::Data(data)) => {
                    carried.down = data;
                    carried.down_at = 0;
                    carried.down_owed = true;
                }
                Ok(ToLocal::End) => carried.ending = true,
                Ok(ToLocal::Refused(reason)) => {
                    let how = match reason {
                        Some(EndReason::Refused | EndReason::NotPublic) => End::Refused,
                        _ => End::Failed,
                    };
                    tunnel.flow_end(flow, how);
                    return true;
                }
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => {
                    // The client let go without a word.
                    tunnel.flow_end(flow, End::Reset);
                    return true;
                }
            }
        }
    }

    /// Moves what the application has sent toward the client.
    fn up(tunnel: &mut Tunnel, buffer: &mut [u8], flow: FlowId, carried: &mut Carried) {
        loop {
            let piece = match carried.up.take() {
                Some(piece) => piece,
                None => {
                    let n = tunnel.flow_recv(flow, buffer);
                    if n == 0 {
                        return;
                    }
                    buffer[..n].to_vec()
                }
            };
            match carried.to_client.try_send(piece) {
                Ok(()) => {}
                Err(TrySendError::Full(piece)) => {
                    carried.up = Some(piece);
                    return;
                }
                // The client has ended the connection, and says so on
                // the other channel.
                Err(TrySendError::Disconnected(_)) => return,
            }
        }
    }
}

/// Runs a bridge until its source of packets is closed or `send` reports
/// that the operating system will take no more.
///
/// Packets from the operating system come on `arriving`. Packets for it
/// are handed to `send`. `counters` is brought up to date about twice a
/// second, for whoever reports the tunnel's state.
///
/// This holds the thread it is called on. It wakes for packets, for the
/// tunnel's timers, and, while any flow is open, once a millisecond for
/// the client, which speaks over channels this loop cannot wait on.
pub fn run(
    bridge: &mut Bridge,
    arriving: &Receiver<Vec<u8>>,
    counters: &Arc<Mutex<Counters>>,
    mut send: impl FnMut(&[u8]) -> bool,
) {
    const IDLE: Duration = Duration::from_millis(50);
    let started = Instant::now();
    let now = || started.elapsed().as_micros() as u64;
    let mut reported = Instant::now();
    loop {
        let wait = if bridge.active() {
            Duration::from_millis(1)
        } else {
            bridge
                .next_tick(now())
                .map(|at| Duration::from_micros(at.saturating_sub(now())))
                .unwrap_or(IDLE)
                .min(IDLE)
        };
        match arriving.recv_timeout(wait) {
            Ok(packet) => {
                bridge.packet_in(&packet, now());
                // Take what else has arrived, but not without end: the
                // answers must go out too.
                for packet in arriving.try_iter().take(64) {
                    bridge.packet_in(&packet, now());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        bridge.pump(now());
        while let Some(packet) = bridge.poll_packet() {
            if !send(&packet) {
                return;
            }
        }
        if reported.elapsed() > Duration::from_millis(500) {
            reported = Instant::now();
            if let Ok(mut counters) = counters.lock() {
                *counters = bridge.report().counters;
            }
        }
    }
}
