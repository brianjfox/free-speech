//! The customer's role: routes, chains, streams, and payment (whitepaper
//! Section 8.1 and Appendix G).
//!
//! [`Customer`] is a state machine that does no input or output. The
//! program around it reports links and cells, asks for routes and streams,
//! and collects [`Action`]s (cells to send) and [`Event`]s (what happened).

pub mod chain;

use std::collections::{HashMap, VecDeque};

use fsp_proto::crypto::handshake::CustomerHandshake;
use fsp_proto::crypto::keys::{ed25519_public, sign};
use fsp_proto::crypto::ratchet::Ratchet;
use fsp_proto::crypto::relay::{Body, CustomerRoute};
use fsp_proto::entropy::Entropy;
use fsp_proto::flow::Window;
use fsp_wire::PROTOCOL_VERSION;
use fsp_wire::cell::{CELL_LEN, Cell, CellKind, Close, KeyType, Open, Opened};
use fsp_wire::command::Command;
use fsp_wire::hash::Sha2;
use fsp_wire::hostname::HostName;
use fsp_wire::message::{EndReason, MESSAGE_MAX, Message, Target};
use fsp_wire::payload::{PAYLOAD_DATA_MAX, Payload, Reassembler, fragments};
use fsp_wire::ticket::Ticket;

/// The shell's name for a link.
pub type LinkId = u32;
/// The customer's own name for a route.
pub type RouteId = u32;

/// Something the shell must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send a cell on a link.
    Send {
        /// The link.
        link: LinkId,
        /// The cell.
        cell: Box<[u8; CELL_LEN]>,
    },
}

/// Something that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A session with one more seller is ready. `hops` is the number of
    /// sellers now on the route.
    Extended {
        /// The route.
        route: RouteId,
        /// Sellers now on the route.
        hops: usize,
    },
    /// A seller sent a message that the customer does not handle itself.
    Message {
        /// The route.
        route: RouteId,
        /// Which seller sent it, counting from 0.
        hop: usize,
        /// The message.
        message: Box<Message>,
    },
    /// The proxy connected a stream.
    StreamConnected {
        /// The route.
        route: RouteId,
        /// The stream.
        stream: u16,
    },
    /// Bytes arrived on a stream. Report them passed on with
    /// [`Customer::stream_flushed`].
    StreamData {
        /// The route.
        route: RouteId,
        /// The stream.
        stream: u16,
        /// The bytes.
        data: Vec<u8>,
    },
    /// A stream ended.
    StreamEnded {
        /// The route.
        route: RouteId,
        /// The stream.
        stream: u16,
        /// Why.
        reason: EndReason,
    },
    /// The proxy granted credit: [`Customer::stream_send`] will accept
    /// more.
    StreamWritable {
        /// The route.
        route: RouteId,
        /// The stream.
        stream: u16,
    },
    /// The route ended. `broken` is true if a cell arrived that no seller
    /// on the route could have sent, which means some seller, or the
    /// network between two of them, damaged it.
    Closed {
        /// The route.
        route: RouteId,
        /// The reason code from the seller, if one closed it.
        reason: Option<u8>,
        /// Whether the route was damaged.
        broken: bool,
    },
}

/// Why a request could not be carried out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No such link.
    NoSuchLink,
    /// No such route.
    NoSuchRoute,
    /// No such seller on the route.
    NoSuchHop,
    /// No such stream.
    NoSuchStream,
    /// A handshake is already in progress on the route.
    Busy,
    /// The seller's key is not a valid key.
    BadKey,
    /// The seller has sent no unused commitment to back a ticket.
    NoCommitment,
    /// The message or name is not in a form that can be sent.
    Malformed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoSuchLink => "no such link",
            Self::NoSuchRoute => "no such route",
            Self::NoSuchHop => "no such seller on the route",
            Self::NoSuchStream => "no such stream",
            Self::Busy => "a handshake is already in progress",
            Self::BadKey => "seller key is not valid",
            Self::NoCommitment => "no unused commitment from the seller",
            Self::Malformed => "cannot be encoded",
        })
    }
}

impl core::error::Error for Error {}

/// The terms of one ticket, chosen by the customer within what the seller
/// publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketTerms {
    /// The payment program.
    pub program: [u8; 32],
    /// The seller's recipient account.
    pub recipient: [u8; 32],
    /// What a winning ticket pays.
    pub face_value: u64,
    /// The win threshold.
    pub win_prob: u64,
    /// Slot at which the value begins to decline.
    pub decay_start: u64,
    /// Slot after which the ticket cannot be redeemed.
    pub expiry: u64,
}

struct Hop {
    incoming: Reassembler,
    commitments: VecDeque<[u8; 32]>,
    ratchet: Ratchet,
}

struct Stream {
    connected: bool,
    window: Window,
}

struct Route {
    link: LinkId,
    number: u32,
    crypto: CustomerRoute,
    hops: Vec<Hop>,
    pending: Option<CustomerHandshake>,
    streams: HashMap<u16, Stream>,
    next_stream: u16,
    /// Set while the customer is sending at a fixed rate on the route.
    burn: Option<Burn>,
}

/// Fixed-rate sending toward one seller on a route.
struct Burn {
    /// Cells per second.
    rate: u32,
    /// The seller that filler is addressed to.
    hop: usize,
    /// The time, in microseconds, from which `sent` is counted.
    since: u64,
    /// Cells sent since then.
    sent: u64,
    /// Cells waiting their turn, already sealed and in order.
    queue: VecDeque<Body>,
}

impl Burn {
    /// Most cells that may wait.
    const QUEUE_MAX: usize = 4096;

    /// Most cells sent at once to make up for a late tick.
    const fn catch_up_max(&self) -> u64 {
        self.rate as u64 / 20 + 1
    }

    fn next_due(&self) -> u64 {
        self.since + ((self.sent + 1) * 1_000_000).div_ceil(self.rate as u64)
    }
}

struct Link {
    next_route: u32,
}

/// A customer.
pub struct Customer {
    ticket_secret: [u8; 32],
    entropy: Box<dyn Entropy>,
    links: HashMap<LinkId, Link>,
    routes: HashMap<RouteId, Route>,
    by_link: HashMap<(LinkId, u32), RouteId>,
    next_id: RouteId,
    now: u64,
    actions: VecDeque<Action>,
    events: VecDeque<Event>,
}

impl Customer {
    /// Creates a customer. `ticket_secret` is the Ed25519 secret key that
    /// signs tickets against the customer's deposit.
    pub fn new(ticket_secret: [u8; 32], entropy: Box<dyn Entropy>) -> Self {
        Self {
            ticket_secret,
            entropy,
            links: HashMap::new(),
            routes: HashMap::new(),
            by_link: HashMap::new(),
            next_id: 1,
            now: 0,
            actions: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// The public key that identifies the customer's deposit.
    pub fn ticket_key(&self) -> [u8; 32] {
        ed25519_public(&self.ticket_secret)
    }

    /// The next cell to send, if any.
    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Reports a new link. `opened_by_us` says which end opened it.
    pub fn link_up(&mut self, link: LinkId, opened_by_us: bool) {
        self.links.insert(
            link,
            Link {
                next_route: if opened_by_us { 1 } else { 2 },
            },
        );
    }

    /// Reports that a link is gone. Every route on it ends.
    pub fn link_down(&mut self, link: LinkId) {
        self.links.remove(&link);
        let ids: Vec<RouteId> = self
            .routes
            .iter()
            .filter(|(_, r)| r.link == link)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.drop_route(id, None, false);
        }
    }

    fn fresh(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.entropy.fill(&mut out);
        out
    }

    /// Opens a route on a link and begins a session with the seller at
    /// the other end, which must hold the secret for `seller_key`.
    /// [`Event::Extended`] follows when the session is ready.
    pub fn open_route(
        &mut self,
        link: LinkId,
        seller_key: &[u8; 32],
        key_type: KeyType,
    ) -> Result<RouteId, Error> {
        let ephemeral = self.fresh();
        let handshake =
            CustomerHandshake::start(seller_key, ephemeral).map_err(|_| Error::BadKey)?;
        let link_state = self.links.get_mut(&link).ok_or(Error::NoSuchLink)?;
        let number = link_state.next_route;
        link_state.next_route = link_state.next_route.wrapping_add(2);
        let id = self.next_id;
        self.next_id += 1;
        let open = Open {
            version: PROTOCOL_VERSION,
            key_type,
            x: handshake.public(),
        };
        self.routes.insert(
            id,
            Route {
                link,
                number,
                crypto: CustomerRoute::new(),
                hops: Vec::new(),
                pending: Some(handshake),
                streams: HashMap::new(),
                next_stream: 1,
                burn: None,
            },
        );
        self.by_link.insert((link, number), id);
        self.send_cell(link, number, CellKind::Open, open.encode());
        Ok(id)
    }

    /// Asks the last seller on a route to extend it to `target`, and
    /// begins a session with the seller there, which must hold the secret
    /// for `seller_key`.
    pub fn extend(
        &mut self,
        route: RouteId,
        target: Target,
        seller_key: &[u8; 32],
        key_type: KeyType,
    ) -> Result<(), Error> {
        let r = self.routes.get(&route).ok_or(Error::NoSuchRoute)?;
        if r.pending.is_some() {
            return Err(Error::Busy);
        }
        let last = r.hops.len().checked_sub(1).ok_or(Error::NoSuchHop)?;
        let ephemeral = self.fresh();
        let handshake =
            CustomerHandshake::start(seller_key, ephemeral).map_err(|_| Error::BadKey)?;
        let message = Message::Extend {
            version: PROTOCOL_VERSION,
            key_type,
            target,
            x: handshake.public(),
        };
        self.routes.get_mut(&route).expect("checked").pending = Some(handshake);
        self.send(route, last, &message)
    }

    /// The number of sellers with which a route has a session.
    pub fn hops(&self, route: RouteId) -> usize {
        self.routes.get(&route).map_or(0, |r| r.hops.len())
    }

    /// Unused commitments held from a seller.
    pub fn commitments(&self, route: RouteId, hop: usize) -> usize {
        self.routes
            .get(&route)
            .and_then(|r| r.hops.get(hop))
            .map_or(0, |h| h.commitments.len())
    }

    fn send_cell(&mut self, link: LinkId, number: u32, kind: CellKind, body: Body) {
        self.actions.push_back(Action::Send {
            link,
            cell: Box::new(Cell::new(number, kind, body).encode()),
        });
    }

    fn send_payload(&mut self, route: RouteId, hop: usize, payload: &Payload) -> Result<(), Error> {
        let r = self.routes.get_mut(&route).ok_or(Error::NoSuchRoute)?;
        let body = r
            .crypto
            .seal(hop, &payload.encode())
            .map_err(|_| Error::NoSuchHop)?;
        if let Some(burn) = &mut r.burn {
            // Sealing is in order and so is the queue. A cell refused
            // here has still been sealed, so the route is of no further
            // use: the layers would no longer agree.
            if burn.queue.len() >= Burn::QUEUE_MAX {
                self.broken(route);
                return Err(Error::Busy);
            }
            burn.queue.push_back(body);
            return Ok(());
        }
        let (link, number) = (r.link, r.number);
        self.send_cell(link, number, CellKind::Relay, body);
        Ok(())
    }

    /// Has the seller at `hop` send toward the customer at `rate` cells
    /// per second, and holds the customer's own sending on the route at
    /// the same rate, with filler addressed to that seller. A rate of
    /// zero ends both. The seller answers only if it refuses, with an
    /// error that arrives as an [`Event::Message`]; the caller then ends
    /// the burning here with a rate of zero.
    ///
    /// The shell must call [`Customer::tick`] as [`Customer::next_tick`]
    /// asks for as long as any route is burning.
    pub fn burn(&mut self, route: RouteId, hop: usize, rate: u32) -> Result<(), Error> {
        // The request goes ahead of the change, at the old pace.
        self.send(route, hop, &Message::Burn { rate, profile: 0 })?;
        let now = self.now;
        let r = self.routes.get_mut(&route).ok_or(Error::NoSuchRoute)?;
        let waiting = match r.burn.take() {
            Some(burn) => burn.queue,
            None => VecDeque::new(),
        };
        if rate == 0 {
            let (link, number) = (r.link, r.number);
            for body in waiting {
                self.send_cell(link, number, CellKind::Relay, body);
            }
        } else {
            r.burn = Some(Burn {
                rate,
                hop,
                since: now,
                sent: 0,
                queue: waiting,
            });
        }
        Ok(())
    }

    /// Tells the customer the time, in microseconds from any fixed origin
    /// that never runs backward, and sends whatever burning routes owe.
    pub fn tick(&mut self, now: u64) {
        self.now = self.now.max(now);
        let now = self.now;
        let mut ids: Vec<RouteId> = self
            .routes
            .iter()
            .filter(|(_, r)| r.burn.is_some())
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        for id in ids {
            let r = self.routes.get_mut(&id).expect("route exists");
            let burn = r.burn.as_mut().expect("route is burning");
            let owed = ((now - burn.since) as u128 * burn.rate as u128 / 1_000_000) as u64;
            let mut due = owed.saturating_sub(burn.sent);
            if due > burn.catch_up_max() {
                due = burn.catch_up_max();
                burn.since = now;
                burn.sent = 0;
            } else {
                burn.sent += due;
            }
            let (link, number) = (r.link, r.number);
            for _ in 0..due {
                let body = match burn.queue.pop_front() {
                    Some(body) => body,
                    None => {
                        let dummy = Payload::new(Command::Dummy, 0, &[], false)
                            .expect("an empty payload is valid");
                        match r.crypto.seal(burn.hop, &dummy.encode()) {
                            Ok(body) => body,
                            Err(_) => break,
                        }
                    }
                };
                self.actions.push_back(Action::Send {
                    link,
                    cell: Box::new(Cell::new(number, CellKind::Relay, body).encode()),
                });
            }
        }
    }

    /// The time at which [`Customer::tick`] next has something to send,
    /// if any route is burning.
    pub fn next_tick(&self) -> Option<u64> {
        self.routes
            .values()
            .filter_map(|r| r.burn.as_ref())
            .map(Burn::next_due)
            .min()
    }

    /// Sends a message to the seller at `hop`.
    pub fn send(&mut self, route: RouteId, hop: usize, message: &Message) -> Result<(), Error> {
        let data = message.encode().map_err(|_| Error::Malformed)?;
        if hop >= self.hops(route) {
            return Err(if self.routes.contains_key(&route) {
                Error::NoSuchHop
            } else {
                Error::NoSuchRoute
            });
        }
        for payload in fragments(message.command(), 0, &data) {
            self.send_payload(route, hop, &payload)?;
        }
        Ok(())
    }

    /// Sends a probe to the seller at `hop` and returns its eight random
    /// bytes. The seller's answer arrives as an [`Event::Message`].
    pub fn probe(&mut self, route: RouteId, hop: usize) -> Result<[u8; 8], Error> {
        let mut bytes = [0u8; 8];
        self.entropy.fill(&mut bytes);
        self.send(route, hop, &Message::Probe(bytes))?;
        Ok(bytes)
    }

    /// Pays the seller at `hop` with one ticket.
    ///
    /// The last seller on a route is paid directly. Any other is paid
    /// through its successor, so that it is paid only if its cells are
    /// arriving there.
    pub fn pay(
        &mut self,
        route: RouteId,
        hop: usize,
        terms: &TicketTerms,
    ) -> Result<Ticket, Error> {
        let nonce = self.fresh();
        let creator = self.ticket_key();
        let r = self.routes.get_mut(&route).ok_or(Error::NoSuchRoute)?;
        let last = r.hops.len().checked_sub(1).ok_or(Error::NoSuchHop)?;
        let h = r.hops.get_mut(hop).ok_or(Error::NoSuchHop)?;
        let rand_hash = h.commitments.pop_front().ok_or(Error::NoCommitment)?;
        let mut ticket = Ticket {
            program: terms.program,
            creator,
            recipient: terms.recipient,
            rand_hash,
            nonce,
            face_value: terms.face_value,
            win_prob: terms.win_prob,
            decay_start: terms.decay_start,
            expiry: terms.expiry,
            creator_sig: [0; 64],
        };
        ticket.creator_sig = sign(&self.ticket_secret, &ticket.hash::<Sha2>());
        if hop == last {
            self.send(route, hop, &Message::Ticket(ticket))?;
        } else {
            let sealed = h.ratchet.seal(&ticket);
            self.send(route, hop + 1, &Message::RatchetPut(sealed.to_vec()))?;
        }
        Ok(ticket)
    }

    /// Asks the last seller on a route to connect a stream to a host.
    /// Returns the stream's number.
    pub fn begin(&mut self, route: RouteId, host: &str, port: u16) -> Result<u16, Error> {
        HostName::parse(host.as_bytes()).map_err(|_| Error::Malformed)?;
        let r = self.routes.get_mut(&route).ok_or(Error::NoSuchRoute)?;
        let last = r.hops.len().checked_sub(1).ok_or(Error::NoSuchHop)?;
        let stream = r.next_stream;
        r.next_stream = r.next_stream.checked_add(1).ok_or(Error::Busy)?;
        r.streams.insert(
            stream,
            Stream {
                connected: false,
                window: Window::default(),
            },
        );
        self.send_stream(
            route,
            last,
            stream,
            &Message::Begin {
                port,
                host: host.to_owned(),
            },
        )?;
        Ok(stream)
    }

    fn send_stream(
        &mut self,
        route: RouteId,
        hop: usize,
        stream: u16,
        message: &Message,
    ) -> Result<(), Error> {
        let data = message.encode().map_err(|_| Error::Malformed)?;
        let payload =
            Payload::new(message.command(), stream, &data, false).map_err(|_| Error::Malformed)?;
        self.send_payload(route, hop, &payload)
    }

    /// Offers bytes to send on a stream. Returns how many were taken. When
    /// fewer than all are taken, wait for [`Event::StreamWritable`].
    pub fn stream_send(
        &mut self,
        route: RouteId,
        stream: u16,
        data: &[u8],
    ) -> Result<usize, Error> {
        let mut taken = 0;
        for chunk in data.chunks(PAYLOAD_DATA_MAX) {
            let r = self.routes.get_mut(&route).ok_or(Error::NoSuchRoute)?;
            let last = r.hops.len().checked_sub(1).ok_or(Error::NoSuchHop)?;
            let s = r.streams.get_mut(&stream).ok_or(Error::NoSuchStream)?;
            if !s.connected || !s.window.sent() {
                break;
            }
            let payload =
                Payload::new(Command::Data, stream, chunk, false).expect("a chunk fits a payload");
            self.send_payload(route, last, &payload)?;
            taken += chunk.len();
        }
        Ok(taken)
    }

    /// Reports that `cells` [`Event::StreamData`]s for a stream have been
    /// passed on, so that the proxy can be granted credit to send more.
    pub fn stream_flushed(&mut self, route: RouteId, stream: u16, cells: u16) {
        let Some(r) = self.routes.get_mut(&route) else {
            return;
        };
        let last = r.hops.len().saturating_sub(1);
        let Some(s) = r.streams.get_mut(&stream) else {
            return;
        };
        if let Some(grant) = s.window.passed_on(cells) {
            let _ = self.send_stream(route, last, stream, &Message::Window(grant));
        }
    }

    /// Ends a stream.
    pub fn stream_end(&mut self, route: RouteId, stream: u16) -> Result<(), Error> {
        let r = self.routes.get_mut(&route).ok_or(Error::NoSuchRoute)?;
        let last = r.hops.len().checked_sub(1).ok_or(Error::NoSuchHop)?;
        r.streams.remove(&stream).ok_or(Error::NoSuchStream)?;
        self.send_stream(route, last, stream, &Message::End(EndReason::Done))
    }

    /// Closes a route.
    pub fn close_route(&mut self, route: RouteId) {
        if let Some(r) = self.routes.get(&route) {
            let (link, number) = (r.link, r.number);
            self.send_cell(link, number, CellKind::Close, Close { reason: 0 }.encode());
        }
        self.drop_route(route, None, false);
    }

    fn drop_route(&mut self, route: RouteId, reason: Option<u8>, broken: bool) {
        if let Some(r) = self.routes.remove(&route) {
            self.by_link.remove(&(r.link, r.number));
            self.events.push_back(Event::Closed {
                route,
                reason,
                broken,
            });
        }
    }

    /// Abandons a damaged route, telling the first seller so that it can
    /// free the route.
    fn broken(&mut self, route: RouteId) {
        if let Some(r) = self.routes.get(&route) {
            let (link, number) = (r.link, r.number);
            self.send_cell(link, number, CellKind::Close, Close { reason: 0 }.encode());
        }
        self.drop_route(route, None, true);
    }

    /// Handles one cell from a link.
    pub fn handle_cell(&mut self, link: LinkId, bytes: &[u8; CELL_LEN]) {
        let Ok(cell) = Cell::decode(bytes) else {
            return;
        };
        let Some(&id) = self.by_link.get(&(link, cell.route)) else {
            return;
        };
        match cell.kind {
            CellKind::Opened => {
                let r = self.routes.get_mut(&id).expect("indexed route exists");
                // OPENED completes the first session only. Later ones are
                // completed by EXTENDED inside the route.
                if !r.hops.is_empty() {
                    return;
                }
                let Some(handshake) = r.pending.take() else {
                    return;
                };
                match Opened::decode(&cell.body) {
                    Ok(opened) => self.finish(id, handshake, &opened.y, &opened.confirm),
                    Err(_) => self.broken(id),
                }
            }
            CellKind::Relay => self.on_relay(id, cell.body),
            CellKind::Close => {
                let reason = Close::decode(&cell.body).ok().map(|c| c.reason);
                self.drop_route(id, reason, false);
            }
            _ => {}
        }
    }

    fn finish(
        &mut self,
        id: RouteId,
        handshake: CustomerHandshake,
        y: &[u8; 32],
        confirm: &[u8; 32],
    ) {
        match handshake.finish(y, confirm) {
            Ok(keys) => {
                let r = self.routes.get_mut(&id).expect("route exists");
                r.crypto.push(&keys);
                r.hops.push(Hop {
                    incoming: Reassembler::new(MESSAGE_MAX),
                    commitments: VecDeque::new(),
                    ratchet: Ratchet::new(&keys.ratchet),
                });
                let hops = r.hops.len();
                self.events.push_back(Event::Extended { route: id, hops });
            }
            // The party that answered does not hold the key the customer
            // asked for. Nothing on this route can be trusted.
            Err(_) => self.broken(id),
        }
    }

    fn on_relay(&mut self, id: RouteId, mut body: Body) {
        let r = self.routes.get_mut(&id).expect("indexed route exists");
        let Ok((hop, plain)) = r.crypto.open(&mut body) else {
            return self.broken(id);
        };
        let Ok(payload) = Payload::decode(&plain) else {
            return self.broken(id);
        };
        let stream = payload.stream();
        if payload.command() == Command::Data {
            return self.on_data(id, hop, stream, payload.data());
        }
        let message = match r.hops[hop].incoming.push(&payload) {
            Ok(Some(m)) => m,
            Ok(None) => return,
            Err(_) => return self.broken(id),
        };
        let Ok(message) = Message::decode(message.command, &message.data) else {
            return self.broken(id);
        };
        let last = r.hops.len() - 1;
        match message {
            Message::Dummy => {}
            Message::Commit(batch) => {
                let held = &mut r.hops[hop].commitments;
                // A seller cannot make the customer hold an unbounded
                // number.
                for c in batch {
                    if held.len() < 256 {
                        held.push_back(c);
                    }
                }
            }
            Message::Extended { y, confirm } if hop == last => {
                if let Some(handshake) = r.pending.take() {
                    self.finish(id, handshake, &y, &confirm);
                }
            }
            Message::Connected if hop == last => {
                if let Some(s) = r.streams.get_mut(&stream) {
                    s.connected = true;
                    self.events
                        .push_back(Event::StreamConnected { route: id, stream });
                }
            }
            Message::End(reason) if hop == last => {
                if r.streams.remove(&stream).is_some() {
                    self.events.push_back(Event::StreamEnded {
                        route: id,
                        stream,
                        reason,
                    });
                }
            }
            Message::Window(credit) if hop == last => {
                if let Some(s) = r.streams.get_mut(&stream) {
                    let was_blocked = s.window.can_send() == 0;
                    if !s.window.granted(credit) {
                        r.streams.remove(&stream);
                        let _ =
                            self.send_stream(id, last, stream, &Message::End(EndReason::Protocol));
                        self.events.push_back(Event::StreamEnded {
                            route: id,
                            stream,
                            reason: EndReason::Protocol,
                        });
                    } else if was_blocked && credit > 0 {
                        self.events
                            .push_back(Event::StreamWritable { route: id, stream });
                    }
                }
            }
            Message::Error { command, .. }
                if command == Command::Extend.code() && hop == last && r.pending.is_some() =>
            {
                r.pending = None;
                self.events.push_back(Event::Message {
                    route: id,
                    hop,
                    message: Box::new(message),
                });
            }
            other => self.events.push_back(Event::Message {
                route: id,
                hop,
                message: Box::new(other),
            }),
        }
    }

    fn on_data(&mut self, id: RouteId, hop: usize, stream: u16, data: &[u8]) {
        let r = self.routes.get_mut(&id).expect("route exists");
        let last = r.hops.len() - 1;
        if hop != last {
            return;
        }
        let Some(s) = r.streams.get_mut(&stream) else {
            return;
        };
        if !s.connected || !s.window.received() {
            r.streams.remove(&stream);
            let _ = self.send_stream(id, last, stream, &Message::End(EndReason::Protocol));
            self.events.push_back(Event::StreamEnded {
                route: id,
                stream,
                reason: EndReason::Protocol,
            });
            return;
        }
        self.events.push_back(Event::StreamData {
            route: id,
            stream,
            data: data.to_vec(),
        });
    }
}
