//! The seller's role: routes, relaying, proxy streams, and tickets
//! (whitepaper Section 8.1 and Appendix G).
//!
//! [`Seller`] is a state machine that does no input or output. The program
//! around it reports what happened (a link came up, a cell arrived, a TCP
//! connection opened) and collects [`Action`]s saying what to do (send a
//! cell, open a TCP connection). It never blocks and never reads a clock.

mod account;
mod tickets;

use std::collections::{HashMap, VecDeque};

use fsp_proto::crypto::handshake::SellerKey;
use fsp_proto::crypto::keys::{ed25519_public, sign, verify};
use fsp_proto::crypto::ratchet::Ratchet;
use fsp_proto::crypto::relay::{Body, Inbound, SellerRoute};
use fsp_proto::entropy::Entropy;
use fsp_proto::flow::Window;
use fsp_wire::PROTOCOL_VERSION;
use fsp_wire::cell::{
    CELL_LEN, Cell, CellKind, Close, KeyType, Open, Opened, Ratchet as RatchetCell,
    route_belongs_to_link_opener,
};
use fsp_wire::codec::Wire;
use fsp_wire::command::Command;
use fsp_wire::hash::Sha2;
use fsp_wire::hostname::HostName;
use fsp_wire::link::{LinkDescription, SignedDescription};
use fsp_wire::medallion::{ContinuityStatement, Medallion};
use fsp_wire::message::{EndReason, ErrorCode, MESSAGE_MAX, Message, Purpose, Target};
use fsp_wire::payload::{PAYLOAD_DATA_MAX, Payload, Reassembler, fragments};
use fsp_wire::services::{ROLE_PROXY, ROLE_RELAY, ServiceDescriptor};
use fsp_wire::table::SignedTable;
use fsp_wire::ticket::Ticket;

pub use account::Account;
pub use tickets::{AcceptAll, DepositView, TicketError};

use tickets::Commitments;

/// The shell's name for a link.
pub type LinkId = u32;

/// Reason codes in CLOSE cells. The values are provisional.
pub mod close {
    /// The route is finished.
    pub const DONE: u8 = 0;
    /// The other end broke the protocol.
    pub const PROTOCOL: u8 = 1;
    /// The version or key type offered is not supported.
    pub const UNSUPPORTED: u8 = 2;
    /// The route went past its credit limit.
    pub const UNPAID: u8 = 3;
    /// The far side of the route is gone.
    pub const FAR_SIDE_GONE: u8 = 4;
    /// A cell arrived that no seller on the route could use.
    pub const UNRECOGNIZED: u8 = 5;
}

/// Names one proxy stream to the shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamRef {
    /// The seller's own number for the route.
    pub route: u64,
    /// The customer's number for the stream.
    pub stream: u16,
}

/// Names a link being made at a customer's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkRequest {
    /// The seller's own number for the route the request came on.
    pub route: u64,
    /// The customer's handle for the link, or `None` at the answering end,
    /// where the customer names no handle.
    pub handle: Option<u16>,
}

/// Slots for which a signed link description is good. Provisional.
pub const DESCRIPTION_LIFETIME_SLOTS: u64 = 150;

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
    /// Resolve the name, refuse any address that is not public, and open a
    /// TCP connection. Answer with [`Seller::stream_connected`] or
    /// [`Seller::stream_failed`].
    Connect {
        /// The stream to connect.
        stream: StreamRef,
        /// The host name, already checked for form and policy.
        host: String,
        /// The TCP port.
        port: u16,
    },
    /// Write bytes to a stream's TCP connection, then report them with
    /// [`Seller::stream_flushed`].
    Write {
        /// The stream.
        stream: StreamRef,
        /// The bytes.
        data: Vec<u8>,
    },
    /// Close a stream's TCP connection, or abandon the attempt to open it.
    Shutdown {
        /// The stream.
        stream: StreamRef,
    },
    /// The customer has granted credit: [`Seller::stream_data`] will accept
    /// more.
    Writable {
        /// The stream.
        stream: StreamRef,
    },
    /// Prepare one end of a new link and gather its candidates. Answer
    /// with [`Seller::description_ready`].
    Describe {
        /// Names this request in the answer.
        request: LinkRequest,
        /// The other end's description, if this end is answering one. The
        /// shell begins connectivity checks toward it at once.
        remote: Option<LinkDescription>,
        /// Set when the link is a Market link that another Peddler will
        /// open: that Peddler's Medallion key, which signed the
        /// description. The shell reports the link, when it comes, to
        /// whatever keeps this seller's place in the Market.
        market: Option<[u8; 32]>,
    },
    /// Finish a link this seller offered, now that the other end has
    /// answered. Report the result with [`Seller::link_up`] followed by
    /// [`Seller::service_link_ready`], or with
    /// [`Seller::service_link_failed`].
    CompleteLink {
        /// The request that made the offer.
        request: LinkRequest,
        /// The other end's description.
        remote: LinkDescription,
    },
    /// Close a link this seller made for a route that has now ended, once
    /// the cells already queued on it have been sent. The seller has
    /// already forgotten the link and does not want a report of its loss.
    CloseLink {
        /// The link.
        link: LinkId,
    },
    /// Give up making a link: the route that asked for it has ended.
    AbandonLink {
        /// The request that was being served.
        request: LinkRequest,
    },
    /// A ticket won. Redeem it.
    Winner {
        /// The ticket.
        ticket: Box<Ticket>,
        /// The random value that opens its commitment.
        rand: [u8; 32],
    },
}

/// What a seller is configured with.
pub struct Config {
    /// The continuity secret key (Ed25519). Sessions opened from a contact
    /// record are keyed to it.
    pub continuity_secret: [u8; 32],
    /// The Medallion secret key (Ed25519), once the seller has a position
    /// in the Market.
    pub medallion_secret: Option<[u8; 32]>,
    /// The signed service descriptor to publish. Its prices and terms are
    /// the ones enforced.
    pub descriptor: ServiceDescriptor,
    /// Ports an open proxy will connect to. Empty means any port.
    pub open_proxy_ports: Vec<u16>,
    /// The highest rate, in cells per second, at which a customer may
    /// have this seller burn on one route. Zero refuses BURN.
    pub burn_rate_max: u32,
}

/// A seller's position in the Market, as it presents it to customers.
#[derive(Debug, Clone)]
pub struct Position {
    /// The founding Medallion, which fixes the address.
    pub founding: Medallion,
    /// The Medallion for the current cycle.
    pub current: Medallion,
    /// The statement tying the position to the continuity key.
    pub continuity: ContinuityStatement,
    /// The routing table, signed by the seller and everyone it lists.
    pub table: SignedTable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RouteKey {
    link: LinkId,
    route: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamState {
    Connecting,
    Open,
}

struct Stream {
    state: StreamState,
    window: Window,
}

enum Far {
    None,
    /// OPEN sent, waiting for OPENED.
    Pending(RouteKey),
    Open(RouteKey),
}

struct Route {
    near: RouteKey,
    far: Far,
    crypto: SellerRoute,
    ratchet: Ratchet,
    incoming: Reassembler,
    streams: HashMap<u16, Stream>,
    account: Account,
    commitments: Commitments,
    /// Service links the customer has had made, by its handles.
    handles: HashMap<u16, LinkId>,
    /// Offers made and not yet completed: handle to the peer's key.
    offers: HashMap<u16, [u8; 32]>,
    /// The offer this seller is answering, if any: who made it.
    answering: Option<[u8; 32]>,
    /// Set while the customer has this seller sending at a fixed rate.
    burn: Option<Burn>,
}

/// Fixed-rate sending toward the customer on one route.
struct Burn {
    /// Cells per second.
    rate: u32,
    /// The time, in microseconds, from which `sent` is counted.
    since: u64,
    /// Cells sent since then.
    sent: u64,
    /// Cells waiting their turn, already encrypted and in order.
    queue: VecDeque<Body>,
}

impl Burn {
    /// Most cells that may wait. Streams are bounded by their windows, so
    /// an honest route stays far below this.
    const QUEUE_MAX: usize = 4096;

    /// Most cells sent at once to make up for a late tick. Beyond it the
    /// lost time is given up, since a burst would itself be a signal.
    const fn catch_up_max(&self) -> u64 {
        self.rate as u64 / 20 + 1
    }

    /// When the next cell is due, in microseconds.
    fn next_due(&self) -> u64 {
        self.since + ((self.sent + 1) * 1_000_000).div_ceil(self.rate as u64)
    }
}

struct Link {
    opened_by_us: bool,
    next_route: u32,
}

/// A seller.
pub struct Seller {
    continuity: SellerKey,
    medallion: Option<SellerKey>,
    medallion_secret: Option<[u8; 32]>,
    descriptor: ServiceDescriptor,
    position: Option<Position>,
    open_proxy_ports: Vec<u16>,
    burn_rate_max: u32,
    now: u64,
    entropy: Box<dyn Entropy>,
    deposits: Box<dyn DepositView>,
    slot: u64,
    links: HashMap<LinkId, Link>,
    targets: HashMap<[u8; 32], LinkId>,
    routes: HashMap<u64, Route>,
    by_near: HashMap<RouteKey, u64>,
    by_far: HashMap<RouteKey, u64>,
    next_route_id: u64,
    actions: VecDeque<Action>,
}

impl Seller {
    /// Creates a seller.
    pub fn new(config: Config, entropy: Box<dyn Entropy>, deposits: Box<dyn DepositView>) -> Self {
        Self {
            continuity: SellerKey::from_ed25519(&config.continuity_secret),
            medallion: config
                .medallion_secret
                .as_ref()
                .map(SellerKey::from_ed25519),
            medallion_secret: config.medallion_secret,
            descriptor: config.descriptor,
            position: None,
            open_proxy_ports: config.open_proxy_ports,
            burn_rate_max: config.burn_rate_max,
            now: 0,
            entropy,
            deposits,
            slot: 0,
            links: HashMap::new(),
            targets: HashMap::new(),
            routes: HashMap::new(),
            by_near: HashMap::new(),
            by_far: HashMap::new(),
            next_route_id: 1,
            actions: VecDeque::new(),
        }
    }

    /// The next thing for the shell to do, if any.
    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// Tells the seller the current Solana slot.
    pub fn set_slot(&mut self, slot: u64) {
        self.slot = slot;
    }

    /// Sets, replaces, or clears the seller's position in the Market. The
    /// shell calls this when the seller joins, each cycle when it has a
    /// new Medallion, and whenever its routing table changes.
    pub fn set_position(&mut self, position: Option<Position>) {
        self.position = position;
    }

    /// Gives the seller a new Medallion key and the descriptor signed
    /// with it, when its position in the Market changes. Routes already
    /// open are not disturbed: their keys are their own.
    pub fn set_identity(
        &mut self,
        medallion_secret: Option<[u8; 32]>,
        descriptor: ServiceDescriptor,
    ) {
        self.medallion = medallion_secret.as_ref().map(SellerKey::from_ed25519);
        self.medallion_secret = medallion_secret;
        self.descriptor = descriptor;
    }

    /// Forgets which link leads to which Peddler, before the links of a
    /// new routing table are named with [`Seller::set_target`].
    pub fn clear_targets(&mut self) {
        self.targets.clear();
    }

    /// The number of routes open.
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Reports a new link. `opened_by_us` says which end opened it, which
    /// decides who may choose which route numbers.
    pub fn link_up(&mut self, link: LinkId, opened_by_us: bool) {
        self.links.insert(
            link,
            Link {
                opened_by_us,
                next_route: if opened_by_us { 1 } else { 2 },
            },
        );
    }

    /// Reports that a link is gone. Every route on it ends.
    pub fn link_down(&mut self, link: LinkId) {
        self.links.remove(&link);
        self.targets.retain(|_, l| *l != link);
        for route in self.routes.values_mut() {
            route.handles.retain(|_, l| *l != link);
        }
        let ids: Vec<u64> = self
            .routes
            .iter()
            .filter(|(_, r)| r.near.link == link || far_key(&r.far).is_some_and(|k| k.link == link))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let near_lost = self.routes[&id].near.link == link;
            if near_lost {
                self.close_route(id, close::DONE, false, true);
            } else {
                self.drop_far(id, ErrorCode::ExtendFailed);
            }
        }
    }

    /// Names the link that reaches the Peddler at a Market address, so that
    /// EXTEND to that address can use it.
    pub fn set_target(&mut self, address: [u8; 32], link: LinkId) {
        self.targets.insert(address, link);
    }

    /// Handles one cell from a link.
    pub fn handle_cell(&mut self, link: LinkId, bytes: &[u8; CELL_LEN]) {
        let Some(link_state) = self.links.get(&link) else {
            return;
        };
        let opened_by_us = link_state.opened_by_us;
        let Ok(cell) = Cell::decode(bytes) else {
            return;
        };
        let key = RouteKey {
            link,
            route: cell.route,
        };
        match cell.kind {
            CellKind::Pad | CellKind::Control => {}
            CellKind::Open => self.on_open(key, opened_by_us, &cell.body),
            CellKind::Opened => self.on_opened(key, &cell.body),
            CellKind::Relay => {
                if let Some(&id) = self.by_near.get(&key) {
                    self.on_relay_from_customer(id, cell.body);
                } else if let Some(&id) = self.by_far.get(&key) {
                    self.on_relay_toward_customer(id, cell.body);
                }
            }
            CellKind::Ratchet => {
                if let Some(&id) = self.by_far.get(&key) {
                    self.on_ratchet(id, &cell.body);
                }
            }
            CellKind::Close => {
                if let Some(&id) = self.by_near.get(&key) {
                    self.close_route(id, close::DONE, false, true);
                } else if let Some(&id) = self.by_far.get(&key) {
                    self.drop_far(id, ErrorCode::ExtendFailed);
                }
            }
        }
    }

    fn send(&mut self, key: RouteKey, kind: CellKind, body: Body) {
        self.actions.push_back(Action::Send {
            link: key.link,
            cell: Box::new(Cell::new(key.route, kind, body).encode()),
        });
    }

    fn on_open(&mut self, key: RouteKey, link_opened_by_us: bool, body: &Body) {
        // The peer chose this number. It may choose odd numbers only if it
        // opened the link.
        if route_belongs_to_link_opener(key.route) != Some(!link_opened_by_us)
            || self.by_near.contains_key(&key)
            || self.by_far.contains_key(&key)
        {
            return;
        }
        let refuse = |this: &mut Self, reason: u8| {
            this.send(key, CellKind::Close, Close { reason }.encode());
        };
        let Ok(open) = Open::decode(body) else {
            return refuse(self, close::PROTOCOL);
        };
        if open.version != PROTOCOL_VERSION {
            return refuse(self, close::UNSUPPORTED);
        }
        let seller_key = match open.key_type {
            KeyType::Continuity => Some(&self.continuity),
            KeyType::Medallion => self.medallion.as_ref(),
        };
        let Some(seller_key) = seller_key else {
            return refuse(self, close::UNSUPPORTED);
        };
        let mut ephemeral = [0u8; 32];
        self.entropy.fill(&mut ephemeral);
        let Ok(reply) = seller_key.respond(&open.x, ephemeral) else {
            return refuse(self, close::PROTOCOL);
        };
        let id = self.next_route_id;
        self.next_route_id += 1;
        let route = Route {
            near: key,
            far: Far::None,
            crypto: SellerRoute::new(&reply.keys),
            ratchet: Ratchet::new(&reply.keys.ratchet),
            incoming: Reassembler::new(MESSAGE_MAX),
            streams: HashMap::new(),
            account: Account::new(
                self.descriptor.relay_price,
                self.descriptor.proxy_price,
                self.descriptor.credit_limit,
            ),
            commitments: Commitments::default(),
            handles: HashMap::new(),
            offers: HashMap::new(),
            answering: None,
            burn: None,
        };
        self.routes.insert(id, route);
        self.by_near.insert(key, id);
        self.send(
            key,
            CellKind::Opened,
            Opened {
                y: reply.y_pub,
                confirm: reply.confirm,
            }
            .encode(),
        );
        self.send_commitments(id);
    }

    fn send_commitments(&mut self, id: u64) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        let batch = route.commitments.issue(&mut *self.entropy);
        if !batch.is_empty() {
            self.reply(id, &Message::Commit(batch));
        }
    }

    /// Sends a message from this seller to the customer.
    fn reply(&mut self, id: u64, message: &Message) {
        let Ok(data) = message.encode() else {
            return;
        };
        let command = message.command();
        for payload in fragments(command, 0, &data) {
            self.originate(id, &payload);
        }
    }

    fn originate(&mut self, id: u64, payload: &Payload) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        route.account.charge(is_stream_command(payload.command()));
        let body = route.crypto.originate(&payload.encode());
        self.send_toward_customer(id, body);
    }

    /// Sends a finished RELAY cell toward the customer, at once or, on a
    /// route that is burning, in its turn.
    fn send_toward_customer(&mut self, id: u64, body: Body) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        match &mut route.burn {
            None => {
                let near = route.near;
                self.send(near, CellKind::Relay, body);
            }
            Some(burn) => {
                if burn.queue.len() >= Burn::QUEUE_MAX {
                    return self.close_route(id, close::PROTOCOL, true, true);
                }
                burn.queue.push_back(body);
            }
        }
    }

    fn on_burn(&mut self, id: u64, rate: u32, profile: u8) {
        if profile != 0 || rate > self.burn_rate_max {
            return self.error(id, Command::Burn, ErrorCode::Unsupported);
        }
        let now = self.now;
        let route = self.routes.get_mut(&id).expect("route exists");
        let waiting = match route.burn.take() {
            Some(burn) => burn.queue,
            None => VecDeque::new(),
        };
        if rate == 0 {
            // Burning ends. What was waiting goes at once.
            let near = route.near;
            for body in waiting {
                self.send(near, CellKind::Relay, body);
            }
        } else {
            route.burn = Some(Burn {
                rate,
                since: now,
                sent: 0,
                queue: waiting,
            });
        }
    }

    /// Tells the seller the time, in microseconds from any fixed origin
    /// that never runs backward, and sends whatever burning routes owe.
    /// The shell calls this no later than [`Seller::next_tick`] asks.
    pub fn tick(&mut self, now: u64) {
        self.now = self.now.max(now);
        let now = self.now;
        let mut ids: Vec<u64> = self
            .routes
            .iter()
            .filter(|(_, r)| r.burn.is_some())
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        for id in ids {
            let route = self.routes.get_mut(&id).expect("route exists");
            let burn = route.burn.as_mut().expect("route is burning");
            let owed = ((now - burn.since) as u128 * burn.rate as u128 / 1_000_000) as u64;
            let mut due = owed.saturating_sub(burn.sent);
            if due > burn.catch_up_max() {
                due = burn.catch_up_max();
                burn.since = now;
                burn.sent = 0;
            } else {
                burn.sent += due;
            }
            let near = route.near;
            for _ in 0..due {
                let body = match burn.queue.pop_front() {
                    Some(body) => body,
                    // Filler is carried like any other cell and is
                    // charged for. A route out of credit gets none.
                    None if route.account.over_limit() => break,
                    None => {
                        route.account.charge(false);
                        let dummy = Payload::new(Command::Dummy, 0, &[], false)
                            .expect("an empty payload is valid");
                        route.crypto.originate(&dummy.encode())
                    }
                };
                self.actions.push_back(Action::Send {
                    link: near.link,
                    cell: Box::new(Cell::new(near.route, CellKind::Relay, body).encode()),
                });
            }
        }
    }

    /// The time at which [`Seller::tick`] next has something to send, if
    /// any route is burning.
    pub fn next_tick(&self) -> Option<u64> {
        self.routes
            .values()
            .filter_map(|r| r.burn.as_ref())
            .map(Burn::next_due)
            .min()
    }

    fn error(&mut self, id: u64, command: Command, code: ErrorCode) {
        self.reply(
            id,
            &Message::Error {
                command: command.code(),
                code,
            },
        );
    }

    fn on_relay_from_customer(&mut self, id: u64, mut body: Body) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        match route.crypto.from_customer(&mut body) {
            Inbound::Forward => {
                route.account.charge(false);
                if route.account.over_limit() {
                    return self.close_route(id, close::UNPAID, true, true);
                }
                match route.far {
                    Far::Open(far) => self.send(far, CellKind::Relay, body),
                    // A cell for a seller that is not there, or not there
                    // yet. No honest customer sends one.
                    Far::None | Far::Pending(_) => {
                        self.close_route(id, close::UNRECOGNIZED, true, true)
                    }
                }
            }
            Inbound::Mine(plain) => {
                let Ok(payload) = Payload::decode(&plain) else {
                    return self.close_route(id, close::PROTOCOL, true, true);
                };
                route.account.charge(is_stream_command(payload.command()));
                self.on_payload(id, payload);
            }
        }
    }

    fn on_payload(&mut self, id: u64, payload: Payload) {
        let command = payload.command();
        // Stream data is the common case and is never fragmented.
        if command == Command::Data {
            if payload.more() {
                return self.close_route(id, close::PROTOCOL, true, true);
            }
            return self.on_data(id, payload.stream(), payload.data());
        }
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        let stream = payload.stream();
        let message = match route.incoming.push(&payload) {
            Ok(Some(m)) => m,
            Ok(None) => return,
            Err(_) => return self.close_route(id, close::PROTOCOL, true, true),
        };
        let unpaid_ok = matches!(
            command,
            Command::ServicesGet
                | Command::MedallionGet
                | Command::Ticket
                | Command::RatchetPut
                | Command::Dummy
        );
        if !unpaid_ok && route.account.over_limit() {
            return self.error(id, command, ErrorCode::Unpaid);
        }
        let Ok(message) = Message::decode(command, &message.data) else {
            return self.error(id, command, ErrorCode::Malformed);
        };
        match message {
            Message::Dummy => {}
            Message::ServicesGet => {
                let descriptor = self.descriptor.clone();
                self.reply(id, &Message::Services(descriptor));
            }
            Message::Probe(bytes) => self.reply(id, &Message::Probed(bytes)),
            Message::Extend {
                version,
                key_type,
                target,
                x,
            } => self.on_extend(id, version, key_type, target, x),
            Message::Ticket(ticket) => self.on_ticket(id, &ticket),
            Message::RatchetPut(sealed) => {
                // The ticket is for the seller before this one. It goes
                // back one link, outside the layered encryption.
                let near = self.routes[&id].near;
                if let Ok(body) = (RatchetCell { sealed: &sealed }).encode() {
                    self.send(near, CellKind::Ratchet, body);
                }
            }
            Message::Begin { port, host } => self.on_begin(id, stream, port, host),
            Message::End(_) => self.end_stream(id, stream, None),
            Message::Window(credit) => self.on_window(id, stream, credit),
            Message::TableGet => match &self.position {
                Some(p) => {
                    let reply = Message::Table {
                        founding: p.founding.clone(),
                        current: p.current.clone(),
                        table: p.table.clone(),
                        relay_price: self.descriptor.relay_price,
                    };
                    self.reply(id, &reply);
                }
                None => self.error(id, command, ErrorCode::Unsupported),
            },
            Message::MedallionGet => match &self.position {
                Some(p) => {
                    let reply = Message::Medallion {
                        founding: p.founding.clone(),
                        current: p.current.clone(),
                        continuity: p.continuity,
                    };
                    self.reply(id, &reply);
                }
                None => self.error(id, command, ErrorCode::Unsupported),
            },
            Message::OfferGet { handle, peer } => self.on_offer_get(id, handle, peer),
            Message::Accept {
                purpose,
                description,
            } => self.on_accept(id, purpose, description),
            Message::AnswerPut {
                handle,
                description,
            } => self.on_answer_put(id, handle, description),
            // Burning needs a clock, which the shell does not yet supply.
            Message::Burn { rate, profile } => self.on_burn(id, rate, profile),
            // Everything else travels toward the customer and has no
            // meaning here.
            _ => self.error(id, command, ErrorCode::Malformed),
        }
    }

    fn on_extend(&mut self, id: u64, version: u8, key_type: KeyType, target: Target, x: [u8; 32]) {
        if self.descriptor.roles & ROLE_RELAY == 0 {
            return self.error(id, Command::Extend, ErrorCode::Unsupported);
        }
        if !matches!(self.routes[&id].far, Far::None) {
            return self.error(id, Command::Extend, ErrorCode::AlreadyExtended);
        }
        let link = match target {
            Target::Address(address) => self.targets.get(&address).copied(),
            Target::Link(handle) => self.routes[&id].handles.get(&handle).copied(),
        };
        let Some(link) = link else {
            return self.error(id, Command::Extend, ErrorCode::NoSuchTarget);
        };
        let Some(link_state) = self.links.get_mut(&link) else {
            return self.error(id, Command::Extend, ErrorCode::NoSuchTarget);
        };
        let far = RouteKey {
            link,
            route: link_state.next_route,
        };
        link_state.next_route = link_state.next_route.wrapping_add(2);
        if far.route == 0 || self.by_far.contains_key(&far) || self.by_near.contains_key(&far) {
            return self.error(id, Command::Extend, ErrorCode::Busy);
        }
        self.routes.get_mut(&id).expect("route exists").far = Far::Pending(far);
        self.by_far.insert(far, id);
        self.send(
            far,
            CellKind::Open,
            Open {
                version,
                key_type,
                x,
            }
            .encode(),
        );
    }

    /// Most service links one route may have made.
    const HANDLES_MAX: usize = 4;

    fn on_offer_get(&mut self, id: u64, handle: u16, peer: [u8; 32]) {
        let route = self.routes.get_mut(&id).expect("route exists");
        if self.medallion_secret.is_none() || self.descriptor.roles & ROLE_RELAY == 0 {
            return self.error(id, Command::OfferGet, ErrorCode::Unsupported);
        }
        if route.handles.contains_key(&handle)
            || route.offers.contains_key(&handle)
            || route.handles.len() + route.offers.len() >= Self::HANDLES_MAX
        {
            return self.error(id, Command::OfferGet, ErrorCode::Busy);
        }
        route.offers.insert(handle, peer);
        self.actions.push_back(Action::Describe {
            request: LinkRequest {
                route: id,
                handle: Some(handle),
            },
            remote: None,
            market: None,
        });
    }

    /// Checks a signed description that names this seller as its peer.
    fn description_is_for_us(&self, description: &SignedDescription) -> bool {
        let Some(secret) = &self.medallion_secret else {
            return false;
        };
        description.peer == ed25519_public(secret)
            && description.expiry >= self.slot
            && description
                .signing_digest::<Sha2>()
                .is_ok_and(|d| verify(&description.signer, &d, &description.signature))
    }

    fn on_accept(&mut self, id: u64, purpose: Purpose, description: SignedDescription) {
        if self.routes[&id].answering.is_some() {
            return self.error(id, Command::Accept, ErrorCode::Unsupported);
        }
        if !self.description_is_for_us(&description) {
            return self.error(id, Command::Accept, ErrorCode::Malformed);
        }
        self.routes.get_mut(&id).expect("route exists").answering = Some(description.signer);
        self.actions.push_back(Action::Describe {
            request: LinkRequest {
                route: id,
                handle: None,
            },
            remote: Some(description.description),
            // A Market link is the other Peddler's to use as well. What
            // it may do with it is decided by what it sends on it.
            market: (purpose == Purpose::Market).then_some(description.signer),
        });
    }

    fn on_answer_put(&mut self, id: u64, handle: u16, description: SignedDescription) {
        let Some(&peer) = self.routes[&id].offers.get(&handle) else {
            return self.error(id, Command::AnswerPut, ErrorCode::Malformed);
        };
        // The answer must come from the seller the offer was made for.
        if description.signer != peer || !self.description_is_for_us(&description) {
            self.routes
                .get_mut(&id)
                .expect("route exists")
                .offers
                .remove(&handle);
            return self.error(id, Command::AnswerPut, ErrorCode::Malformed);
        }
        self.actions.push_back(Action::CompleteLink {
            request: LinkRequest {
                route: id,
                handle: Some(handle),
            },
            remote: description.description,
        });
    }

    /// Supplies the description the shell prepared for an
    /// [`Action::Describe`]. The seller signs it for the peer and sends it
    /// to the customer.
    pub fn description_ready(&mut self, request: LinkRequest, description: LinkDescription) {
        let Some(secret) = self.medallion_secret else {
            return;
        };
        let Some(route) = self.routes.get_mut(&request.route) else {
            return;
        };
        let peer = match request.handle {
            Some(handle) => route.offers.get(&handle).copied(),
            None => route.answering.take(),
        };
        let Some(peer) = peer else {
            return;
        };
        let mut signed = SignedDescription {
            description,
            signer: ed25519_public(&secret),
            peer,
            expiry: self.slot.saturating_add(DESCRIPTION_LIFETIME_SLOTS),
            signature: [0; 64],
        };
        let Ok(digest) = signed.signing_digest::<Sha2>() else {
            return;
        };
        signed.signature = sign(&secret, &digest);
        let message = match request.handle {
            Some(handle) => Message::Offer {
                handle,
                description: signed,
            },
            None => Message::Answer(signed),
        };
        self.reply(request.route, &message);
    }

    /// Reports that a link this seller offered is up. The shell has
    /// already reported the link itself with [`Seller::link_up`].
    pub fn service_link_ready(&mut self, request: LinkRequest, link: LinkId) {
        let (Some(route), Some(handle)) = (self.routes.get_mut(&request.route), request.handle)
        else {
            return;
        };
        if route.offers.remove(&handle).is_some() {
            route.handles.insert(handle, link);
            self.reply(request.route, &Message::Linked { handle, status: 0 });
        }
    }

    /// Reports that a link this seller offered could not be made.
    pub fn service_link_failed(&mut self, request: LinkRequest) {
        let (Some(route), Some(handle)) = (self.routes.get_mut(&request.route), request.handle)
        else {
            return;
        };
        if route.offers.remove(&handle).is_some() {
            self.reply(request.route, &Message::Linked { handle, status: 1 });
        }
    }

    fn on_opened(&mut self, key: RouteKey, body: &Body) {
        let Some(&id) = self.by_far.get(&key) else {
            return;
        };
        let route = self.routes.get_mut(&id).expect("indexed route exists");
        if !matches!(route.far, Far::Pending(k) if k == key) {
            return;
        }
        let Ok(opened) = Opened::decode(body) else {
            return self.drop_far(id, ErrorCode::ExtendFailed);
        };
        route.far = Far::Open(key);
        self.reply(
            id,
            &Message::Extended {
                y: opened.y,
                confirm: opened.confirm,
            },
        );
    }

    fn on_relay_toward_customer(&mut self, id: u64, mut body: Body) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        if !matches!(route.far, Far::Open(_)) {
            return;
        }
        route.account.charge(false);
        route.crypto.toward_customer(&mut body);
        self.send_toward_customer(id, body);
    }

    fn on_ratchet(&mut self, id: u64, body: &Body) {
        let Ok(cell) = RatchetCell::decode(body) else {
            return;
        };
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        if let Ok(ticket) = route.ratchet.open(cell.sealed) {
            self.on_ticket(id, &ticket);
        }
    }

    fn on_ticket(&mut self, id: u64, ticket: &Ticket) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        match tickets::accept(
            ticket,
            &self.descriptor,
            &mut route.commitments,
            &*self.deposits,
            self.slot,
        ) {
            Ok(accepted) => {
                route.account.pay(accepted.expected_value);
                if let Some(rand) = accepted.winning_rand {
                    self.actions.push_back(Action::Winner {
                        ticket: Box::new(*ticket),
                        rand,
                    });
                }
                if self.routes[&id].commitments.running_low() {
                    self.send_commitments(id);
                }
            }
            Err(_) => self.error(id, Command::Ticket, ErrorCode::BadTicket),
        }
    }

    fn on_begin(&mut self, id: u64, stream: u16, port: u16, host: String) {
        let end = |this: &mut Self, reason: EndReason| {
            this.send_stream(id, stream, &Message::End(reason));
        };
        if stream == 0 || self.routes[&id].streams.contains_key(&stream) {
            return end(self, EndReason::Protocol);
        }
        if self.descriptor.roles & ROLE_PROXY == 0 {
            return end(self, EndReason::Refused);
        }
        let allowed = match HostName::parse(host.as_bytes()) {
            Ok(name) => {
                self.descriptor.allows(name, port)
                    && (self.descriptor.roles & fsp_wire::services::ROLE_OPEN_PROXY == 0
                        || self.open_proxy_ports.is_empty()
                        || self.open_proxy_ports.contains(&port))
            }
            Err(_) => false,
        };
        if !allowed {
            return end(self, EndReason::Refused);
        }
        self.routes
            .get_mut(&id)
            .expect("route exists")
            .streams
            .insert(
                stream,
                Stream {
                    state: StreamState::Connecting,
                    window: Window::default(),
                },
            );
        self.actions.push_back(Action::Connect {
            stream: StreamRef { route: id, stream },
            host,
            port,
        });
    }

    fn send_stream(&mut self, id: u64, stream: u16, message: &Message) {
        let Ok(data) = message.encode() else {
            return;
        };
        if let Ok(payload) = Payload::new(message.command(), stream, &data, false) {
            self.originate(id, &payload);
        }
    }

    fn on_data(&mut self, id: u64, stream: u16, data: &[u8]) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        if route.account.over_limit() {
            return self.error(id, Command::Data, ErrorCode::Unpaid);
        }
        let Some(s) = route.streams.get_mut(&stream) else {
            // Data for a stream that has ended. It was sent before the
            // customer learned of the end.
            return;
        };
        if s.state != StreamState::Open || !s.window.received() {
            return self.end_stream(id, stream, Some(EndReason::Protocol));
        }
        self.actions.push_back(Action::Write {
            stream: StreamRef { route: id, stream },
            data: data.to_vec(),
        });
    }

    fn on_window(&mut self, id: u64, stream: u16, credit: u16) {
        let Some(s) = self
            .routes
            .get_mut(&id)
            .and_then(|r| r.streams.get_mut(&stream))
        else {
            return;
        };
        let was_blocked = s.window.can_send() == 0;
        if !s.window.granted(credit) {
            return self.end_stream(id, stream, Some(EndReason::Protocol));
        }
        if was_blocked && credit > 0 {
            self.actions.push_back(Action::Writable {
                stream: StreamRef { route: id, stream },
            });
        }
    }

    /// Ends a stream. `tell_customer` carries the reason to send, if the
    /// customer does not already know.
    fn end_stream(&mut self, id: u64, stream: u16, tell_customer: Option<EndReason>) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        if route.streams.remove(&stream).is_none() {
            return;
        }
        self.actions.push_back(Action::Shutdown {
            stream: StreamRef { route: id, stream },
        });
        if let Some(reason) = tell_customer {
            self.send_stream(id, stream, &Message::End(reason));
        }
    }

    /// Reports that the TCP connection for a stream is open.
    pub fn stream_connected(&mut self, stream: StreamRef) {
        let Some(s) = self
            .routes
            .get_mut(&stream.route)
            .and_then(|r| r.streams.get_mut(&stream.stream))
        else {
            return;
        };
        if s.state == StreamState::Connecting {
            s.state = StreamState::Open;
            self.send_stream(stream.route, stream.stream, &Message::Connected);
        }
    }

    /// Reports that a stream could not be connected.
    pub fn stream_failed(&mut self, stream: StreamRef, reason: EndReason) {
        let Some(route) = self.routes.get_mut(&stream.route) else {
            return;
        };
        if route.streams.remove(&stream.stream).is_some() {
            self.send_stream(stream.route, stream.stream, &Message::End(reason));
        }
    }

    /// Offers bytes read from a stream's TCP connection. Returns how many
    /// were taken. When fewer than all are taken the shell stops reading
    /// until it sees [`Action::Writable`] for the stream.
    pub fn stream_data(&mut self, stream: StreamRef, data: &[u8]) -> usize {
        let mut taken = 0;
        for chunk in data.chunks(PAYLOAD_DATA_MAX) {
            let Some(s) = self
                .routes
                .get_mut(&stream.route)
                .and_then(|r| r.streams.get_mut(&stream.stream))
            else {
                break;
            };
            if s.state != StreamState::Open || !s.window.sent() {
                break;
            }
            let payload = Payload::new(Command::Data, stream.stream, chunk, false)
                .expect("a chunk fits a payload");
            self.originate(stream.route, &payload);
            taken += chunk.len();
        }
        taken
    }

    /// Reports that `cells` [`Action::Write`]s for a stream have been
    /// written to its TCP connection, so that the customer can be granted
    /// credit to send more.
    pub fn stream_flushed(&mut self, stream: StreamRef, cells: u16) {
        let Some(s) = self
            .routes
            .get_mut(&stream.route)
            .and_then(|r| r.streams.get_mut(&stream.stream))
        else {
            return;
        };
        if let Some(grant) = s.window.passed_on(cells) {
            self.send_stream(stream.route, stream.stream, &Message::Window(grant));
        }
    }

    /// Reports that a stream's TCP connection closed or failed.
    pub fn stream_closed(&mut self, stream: StreamRef, reason: EndReason) {
        let Some(route) = self.routes.get_mut(&stream.route) else {
            return;
        };
        if route.streams.remove(&stream.stream).is_some() {
            self.send_stream(stream.route, stream.stream, &Message::End(reason));
        }
    }

    /// Detaches the far side of a route and tells the customer.
    fn drop_far(&mut self, id: u64, code: ErrorCode) {
        let Some(route) = self.routes.get_mut(&id) else {
            return;
        };
        let was_pending = matches!(route.far, Far::Pending(_));
        if let Some(far) = far_key(&route.far) {
            self.by_far.remove(&far);
        }
        route.far = Far::None;
        if was_pending {
            self.error(id, Command::Extend, code);
        } else {
            // An established chain has lost its tail. The customer finds
            // out from the close and rebuilds.
            self.close_route(id, close::FAR_SIDE_GONE, true, false);
        }
    }

    /// Ends a route, optionally telling each side.
    fn close_route(&mut self, id: u64, reason: u8, tell_near: bool, tell_far: bool) {
        let Some(route) = self.routes.remove(&id) else {
            return;
        };
        self.by_near.remove(&route.near);
        for stream in route.streams.keys() {
            self.actions.push_back(Action::Shutdown {
                stream: StreamRef {
                    route: id,
                    stream: *stream,
                },
            });
        }
        if tell_near && self.links.contains_key(&route.near.link) {
            self.send(route.near, CellKind::Close, Close { reason }.encode());
        }
        if let Some(far) = far_key(&route.far) {
            self.by_far.remove(&far);
            if tell_far && self.links.contains_key(&far.link) {
                self.send(far, CellKind::Close, Close { reason }.encode());
            }
        }
        // Links made for this route serve no other. Routes that the peer
        // may have opened on one end when the link goes.
        let mut handles: Vec<(u16, LinkId)> = route.handles.into_iter().collect();
        handles.sort_unstable();
        for (_, link) in handles {
            self.actions.push_back(Action::CloseLink { link });
            self.link_down(link);
        }
        let mut offers: Vec<u16> = route.offers.into_keys().collect();
        offers.sort_unstable();
        for handle in offers {
            self.actions.push_back(Action::AbandonLink {
                request: LinkRequest {
                    route: id,
                    handle: Some(handle),
                },
            });
        }
        if route.answering.is_some() {
            self.actions.push_back(Action::AbandonLink {
                request: LinkRequest {
                    route: id,
                    handle: None,
                },
            });
        }
    }

    /// The account of a route, for the shell's reporting and for tests.
    pub fn account(&self, route: u64) -> Option<&Account> {
        self.routes.get(&route).map(|r| &r.account)
    }

    /// The seller's numbers for the routes now open.
    pub fn route_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.routes.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// The descriptor being published, as encoded bytes.
    pub fn descriptor_bytes(&self) -> Vec<u8> {
        self.descriptor.to_bytes().unwrap_or_default()
    }
}

fn far_key(far: &Far) -> Option<RouteKey> {
    match far {
        Far::None => None,
        Far::Pending(k) | Far::Open(k) => Some(*k),
    }
}

fn is_stream_command(command: Command) -> bool {
    matches!(
        command,
        Command::Begin | Command::Connected | Command::Data | Command::End | Command::Window
    )
}
