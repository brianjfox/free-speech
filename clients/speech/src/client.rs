//! The link to the server, and the streams carried over it.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

use fsp_customer::chain::{Chain, ChainBuilder, Guard, Progress};
use fsp_customer::{Action, Customer, Event, TicketTerms};
use fsp_link::direct::{Dialer, LinkEvent};
use fsp_proto::crypto::keys::verify;
use fsp_proto::entropy::Entropy;
use fsp_proto::flow::INITIAL_WINDOW;
use fsp_proto::medallion::{ChainView, Network};
use fsp_wire::cell::{CELL_LEN, KeyType};
use fsp_wire::contact::ContactRecord;
use fsp_wire::hash::Sha2;
use fsp_wire::message::{ErrorCode, Message, Target};
use fsp_wire::services::{ROLE_PROXY, ROLE_RELAY, ServiceDescriptor};

use crate::OsEntropy;
use crate::socks::{FromLocal, ToLocal};

const LINK: u32 = 1;

/// How long a connection attempt may take before it is abandoned and
/// another is made. An attempt that will succeed does so in a few round
/// trips. One made while the system is still changing its routes, as when
/// a tunnel has just come up, can be bound to an address that stops
/// working, and waiting longer does not help it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);

/// How long the server may be silent before the client asks whether it
/// is there.
const PROBE_AFTER: Duration = Duration::from_secs(3);

/// How long the server may be silent before the client gives it up. The
/// link layer notices a dead peer too, but takes far longer.
const SILENCE_MAX: Duration = Duration::from_secs(10);

/// The longest wait between attempts to reach a server that is not
/// answering.
const RETRY_MAX: Duration = Duration::from_secs(30);

/// The longest wait between attempts to build a chain through the
/// Market.
const MARKET_RETRY_MAX: Duration = Duration::from_secs(4);

/// The chance of winning the client gives its tickets, unless the server
/// asks for more: one in a hundred. Fewer winners mean fewer
/// transactions for the server to pay for, and more variance in what a
/// customer ends up paying.
const WIN_PROB: u64 = u64::MAX / 100;

/// Slots added to the least a server asks for before a ticket's value
/// starts to fall and before it expires, about two minutes, to allow for
/// this client's view of the slot being behind the server's.
const SLOT_MARGIN: u64 = 300;

/// How long a chain may take to build through the Market: two
/// navigations, two links between sellers, and an extension over each.
const BUILD_TIMEOUT: Duration = Duration::from_secs(30);

/// Navigations a chain may take in all. Two are needed. More are used
/// when a random point leads to the guard, to the seller already chosen,
/// or to one that does not offer the role wanted, which in a small
/// Market is often.
const NAVIGATIONS: u32 = 12;

/// The Market the client chooses its chain from.
#[derive(Clone)]
pub struct Market {
    /// The parameters its members agree on.
    pub network: Network,
    /// Where the slot and the block hashes its Medallions are bound to
    /// come from: a Solana cluster, or a test Market's one agreed value.
    pub chain: Arc<dyn ChainView>,
}

impl std::fmt::Debug for Market {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Market")
            .field("network", &self.network)
            .finish_non_exhaustive()
    }
}

/// What the client pays with.
#[derive(Debug, Clone)]
pub struct Wallet {
    /// The key that signs tickets against the deposit.
    pub ticket_secret: [u8; 32],
    /// The payment program the deposit is held by.
    pub program: [u8; 32],
    /// The token the deposit holds.
    pub mint: [u8; 32],
    /// The Solana slot, kept current by whoever made the wallet. Zero
    /// until it is first known.
    pub slot: Arc<AtomicU64>,
}

/// A server's terms, from its description.
struct Terms {
    recipient: [u8; 32],
    /// The dearer of its two prices, in base units a gibibyte.
    price: u64,
    win_prob: u64,
    face_value_min: u64,
    face_value_max: u64,
    slots_to_decay: u64,
    slots_to_expiry: u64,
    credit_limit: u32,
}

/// Where the client stands with its server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// No server has been named, or the person disconnected.
    Disconnected,
    /// Reaching the server.
    Connecting,
    /// Carrying connections.
    Connected,
    /// The server could not be reached or was lost. Another attempt is
    /// coming.
    Waiting(String),
    /// The server cannot be used, and trying again will not help.
    Unusable(String),
}

impl State {
    /// A one-word name for programs to read.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Waiting(_) => "waiting",
            Self::Unusable(_) => "unusable",
        }
    }

    /// What went wrong, if something did.
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Waiting(why) | Self::Unusable(why) => Some(why),
            _ => None,
        }
    }
}

/// Figures since the client started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    /// Bytes of programs' data sent to the server.
    pub bytes_up: u64,
    /// Bytes of data delivered to programs.
    pub bytes_down: u64,
    /// Connections carried.
    pub carried: u64,
    /// Connections that could not be made.
    pub refused: u64,
    /// Tickets given to servers.
    pub tickets: u64,
    /// What those tickets were worth on average, in the token's base
    /// units: what the client has paid, in expectation.
    pub paid: u64,
}

struct Local {
    to_local: Sender<ToLocal>,
    upstream: Receiver<Vec<u8>>,
    /// Data taken from the program and not yet accepted by the stream.
    pending: Vec<u8>,
    /// The stream, once BEGIN has been sent.
    stream: Option<u16>,
    connected: bool,
    /// The program has closed its end.
    finished: bool,
}

struct Session {
    dialer: Dialer,
    customer: Customer,
    route: Option<u32>,
    ready: bool,
    started: Instant,
    /// When a cell last arrived from the server.
    heard: Instant,
    /// When the server was last asked whether it is there.
    probed: Instant,
    outbox: VecDeque<Box<[u8; CELL_LEN]>>,
    /// The terms of each server on the chain that charges, once it has
    /// described itself.
    terms: Vec<Option<Terms>>,
    /// Cells sent and received, all of which the server may charge for.
    cells: u64,
    /// Expected value of the tickets given to each server, in 2^-20 of
    /// a base unit.
    paid: Vec<u128>,
    /// Builds the chain, when it is chosen from the Market. Kept after
    /// the chain stands, for the routes it is still closing.
    builder: Option<ChainBuilder>,
    /// The chain the builder made.
    built: Option<Chain>,
}

/// The client.
pub struct Client {
    /// The servers to go through, the one the client connects to first.
    /// Empty when no server has been named.
    chain: Vec<ContactRecord>,
    session: Option<Session>,
    state: State,
    retry_at: Option<Instant>,
    retry_delay: Duration,
    locals: HashMap<u64, Local>,
    by_stream: HashMap<u16, u64>,
    events: Receiver<FromLocal>,
    totals: Totals,
    wallet: Option<Wallet>,
    /// Set when the chain is to be chosen from the Market, beginning at
    /// the one server named, instead of being the servers named.
    market: Option<Market>,
    /// Chains built through the Market since the client started.
    chains_built: u64,
}

/// The terms a server's description sets for a customer that pays it at
/// this price, or why this wallet cannot pay it.
fn terms_of(
    d: &ServiceDescriptor,
    price: u64,
    wallet: Option<&Wallet>,
) -> Result<Option<Terms>, &'static str> {
    if price == 0 {
        return Ok(None);
    }
    let Some(wallet) = wallet else {
        return Err("the server charges, and this client has no wallet");
    };
    if !d.programs.contains(&wallet.program) || d.mint != wallet.mint {
        return Err("the server wants to be paid in a way this wallet cannot");
    }
    Ok(Some(Terms {
        recipient: d.recipient,
        price,
        win_prob: d.win_prob_min.max(WIN_PROB),
        face_value_min: d.face_value_min,
        face_value_max: d.face_value_max,
        slots_to_decay: d.min_slots_to_decay,
        slots_to_expiry: d.min_slots_to_expiry,
        credit_limit: d.credit_limit,
    }))
}

fn socket_addr(record: &ContactRecord) -> SocketAddr {
    let v6 = Ipv6Addr::from(record.address);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, record.port)
}

/// Whether a contact record is signed by the key it names.
pub fn contact_is_authentic(record: &ContactRecord) -> bool {
    verify(
        &record.continuity_key,
        &record.signing_digest::<Sha2>(),
        &record.signature,
    )
}

impl Client {
    /// Creates a client that serves the local connections arriving on
    /// `events`. It has no server until [`Client::connect`] is called.
    pub fn new(events: Receiver<FromLocal>) -> Self {
        Self {
            chain: Vec::new(),
            session: None,
            state: State::Disconnected,
            retry_at: None,
            retry_delay: Duration::from_secs(1),
            locals: HashMap::new(),
            by_stream: HashMap::new(),
            events,
            totals: Totals::default(),
            wallet: None,
            market: None,
            chains_built: 0,
        }
    }

    /// Gives the client the means to pay a server that charges. Without
    /// it, such a server cannot be used. Takes effect at the next
    /// connection.
    pub fn set_wallet(&mut self, wallet: Option<Wallet>) {
        self.wallet = wallet;
    }

    /// Where the client stands.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Figures since the client started.
    pub fn totals(&self) -> Totals {
        self.totals
    }

    /// The server's address, if one has been named.
    pub fn server_address(&self) -> Option<SocketAddr> {
        self.chain.first().map(socket_addr)
    }

    /// Servers on the chain.
    pub fn hops(&self) -> usize {
        match self.market {
            Some(_) if self.chain.is_empty() => 0,
            Some(_) => 3,
            None => self.chain.len(),
        }
    }

    /// Whether the chain is chosen from the Market.
    pub fn from_market(&self) -> bool {
        self.market.is_some()
    }

    /// Whether that Market is a test Market, made in one step by one
    /// party, and not one its servers formed.
    pub fn test_market(&self) -> bool {
        self.market
            .as_ref()
            .is_some_and(|m| m.network.cycle_slots == fsp_proto::medallion::TEST_CYCLE_SLOTS)
    }

    /// Chains built through the Market since the client started.
    pub fn chains_built(&self) -> u64 {
        self.chains_built
    }

    /// The Market addresses of the servers on the chain now in use, if
    /// it was chosen from the Market: guard, relay, proxy.
    pub fn seats(&self) -> Option<[[u8; 32]; 3]> {
        let chain = self.session.as_ref()?.built.as_ref()?;
        Some([chain.guard, chain.relay.address, chain.proxy.address])
    }

    /// Names a server in the Market and begins building a chain from it:
    /// the server named is the guard, and the two after it are found by
    /// navigating to random points on the Market's ring, checking every
    /// Medallion and routing table on the way.
    ///
    /// The guard sees who the customer is. It cannot choose who comes
    /// after it, and neither can anyone else, which is the point.
    pub fn connect_market(
        &mut self,
        guard: ContactRecord,
        market: Market,
    ) -> Result<(), &'static str> {
        if !contact_is_authentic(&guard) {
            return Err("the contact record is not signed by the key it names");
        }
        self.drop_session(None);
        self.chain = vec![guard];
        self.market = Some(market);
        self.retry_delay = Duration::from_secs(1);
        self.start();
        Ok(())
    }

    /// Connections now being carried or opened.
    pub fn streams(&self) -> usize {
        self.locals.len()
    }

    /// Names the server and begins connecting to it, leaving any other.
    pub fn connect(&mut self, record: ContactRecord) -> Result<(), &'static str> {
        self.connect_chain(vec![record])
    }

    /// Names a chain of servers and begins connecting through it,
    /// leaving any other. The client connects to the first, which must
    /// keep a link to the second, and so on. The last is the proxy.
    ///
    /// Each server sees only the one before it and the one after, so
    /// that none sees both who the customer is and where the customer
    /// connects. That is worth something only if the servers are run by
    /// different people, which choosing them by hand cannot ensure: the
    /// Market, which chooses them at random, is not built.
    pub fn connect_chain(&mut self, chain: Vec<ContactRecord>) -> Result<(), &'static str> {
        if chain.is_empty() {
            return Err("no server was named");
        }
        if !chain.iter().all(contact_is_authentic) {
            return Err("the contact record is not signed by the key it names");
        }
        self.drop_session(None);
        self.chain = chain;
        self.market = None;
        self.retry_delay = Duration::from_secs(1);
        self.start();
        Ok(())
    }

    /// Leaves the server. Connections in progress end.
    pub fn disconnect(&mut self) {
        if let Some(session) = &mut self.session
            && let Some(route) = session.route
        {
            session.customer.close_route(route);
            Self::flush(session);
        }
        self.drop_session(None);
        self.chain.clear();
        self.retry_at = None;
        self.state = State::Disconnected;
    }

    fn start(&mut self) {
        let Some(record) = self.chain.first() else {
            return;
        };
        self.retry_at = None;
        match Dialer::connect(socket_addr(record), record.fingerprint, record.knock) {
            Ok(dialer) => {
                let ticket_secret = match &self.wallet {
                    Some(wallet) => wallet.ticket_secret,
                    // Never used to pay, but the core wants a key.
                    None => {
                        let mut secret = [0u8; 32];
                        OsEntropy.fill(&mut secret);
                        secret
                    }
                };
                self.session = Some(Session {
                    dialer,
                    customer: Customer::new(ticket_secret, Box::new(OsEntropy)),
                    route: None,
                    ready: false,
                    started: Instant::now(),
                    heard: Instant::now(),
                    probed: Instant::now(),
                    outbox: VecDeque::new(),
                    terms: (0..self.hops()).map(|_| None).collect(),
                    cells: 0,
                    paid: vec![0; self.hops()],
                    builder: None,
                    built: None,
                });
                self.state = State::Connecting;
            }
            Err(e) => self.lost(&e.to_string()),
        }
    }

    /// Ends the session and every connection on it.
    fn drop_session(&mut self, _why: Option<&str>) {
        self.session = None;
        self.by_stream.clear();
        for (_, local) in self.locals.drain() {
            let _ = local.to_local.send(if local.connected {
                ToLocal::End
            } else {
                ToLocal::Refused(None)
            });
        }
    }

    /// The server was lost or could not be reached: try again later.
    fn lost(&mut self, why: &str) {
        self.drop_session(Some(why));
        self.state = State::Waiting(why.to_owned());
        self.retry_at = Some(Instant::now() + self.retry_delay);
        // A chain from the Market is chosen afresh each time, so the
        // next attempt is not a repeat of this one and need not wait as
        // long: a chain that failed for one dead seller will likely
        // miss it next time.
        let longest = match self.market {
            Some(_) => MARKET_RETRY_MAX,
            None => RETRY_MAX,
        };
        self.retry_delay = (self.retry_delay * 2).min(longest);
    }

    /// The server cannot be used at all.
    fn unusable(&mut self, why: &str) {
        self.drop_session(Some(why));
        self.state = State::Unusable(why.to_owned());
        self.retry_at = None;
    }

    fn flush(session: &mut Session) {
        while let Some(Action::Send { cell, .. }) = session.customer.poll_action() {
            session.outbox.push_back(cell);
            session.cells += 1;
        }
        while let Some(cell) = session.outbox.front() {
            match session.dialer.send(&cell[..]) {
                Ok(true) => {
                    session.outbox.pop_front();
                }
                _ => break,
            }
        }
    }

    /// Runs the client once, waiting at most `max_wait` for the network.
    pub fn step(&mut self, max_wait: Duration) {
        if self.session.is_none() {
            if self.retry_at.is_some_and(|at| Instant::now() >= at) {
                self.start();
            }
            // With no session there is no socket to wait on.
            std::thread::sleep(max_wait.min(Duration::from_millis(20)));
        }
        self.step_link(max_wait);
        self.step_protocol();
        self.step_locals();
        self.step_payment();
        if let Some(session) = &mut self.session {
            Self::flush(session);
        }
    }

    fn step_link(&mut self, max_wait: Duration) {
        let Some(session) = &mut self.session else {
            return;
        };
        // Each further server takes a few round trips more.
        let patience = match self.market {
            Some(_) => BUILD_TIMEOUT,
            None => CONNECT_TIMEOUT + Duration::from_secs(3) * (self.chain.len() as u32 - 1),
        };
        if !session.ready && session.started.elapsed() > patience {
            return self.lost("the server did not answer");
        }
        // While connections are active, their threads report over a
        // channel that the socket wait does not watch.
        let wait = if self.locals.is_empty() {
            max_wait
        } else {
            max_wait.min(Duration::from_millis(1))
        };
        let events = match session.dialer.step(wait) {
            Ok(events) => events,
            Err(e) => return self.lost(&e.to_string()),
        };
        let record = self.chain.first().expect("a session has a server");
        for event in events {
            match event {
                LinkEvent::Opened(_) if self.market.is_some() => {
                    session.customer.link_up(LINK, true);
                    let market = self.market.as_ref().expect("checked");
                    // The points that choose the sellers must be ones no
                    // seller could have foreseen.
                    let mut seed = [0u8; 32];
                    OsEntropy.fill(&mut seed);
                    let guard = Guard {
                        link: LINK,
                        continuity_key: record.continuity_key,
                    };
                    match ChainBuilder::start(
                        &mut session.customer,
                        guard,
                        market.network,
                        seed,
                        NAVIGATIONS,
                    ) {
                        Ok(builder) => session.builder = Some(builder),
                        Err(e) => return self.lost(&e.to_string()),
                    }
                }
                LinkEvent::Opened(_) => {
                    session.customer.link_up(LINK, true);
                    match session.customer.open_route(
                        LINK,
                        &record.continuity_key,
                        KeyType::Continuity,
                    ) {
                        Ok(route) => session.route = Some(route),
                        Err(e) => return self.lost(&e.to_string()),
                    }
                }
                LinkEvent::Message(_, data) => {
                    if let Ok(cell) = <&[u8; CELL_LEN]>::try_from(&data[..]) {
                        session.customer.handle_cell(LINK, cell);
                        session.heard = Instant::now();
                        session.cells += 1;
                    }
                }
                LinkEvent::Closed(_) => return self.lost("the link to the server closed"),
            }
        }
        if session.ready {
            let now = Instant::now();
            let silent = now.duration_since(session.heard);
            if silent > SILENCE_MAX {
                return self.lost("the server stopped answering");
            }
            if silent > PROBE_AFTER
                && now.duration_since(session.probed) > PROBE_AFTER
                && let Some(route) = session.route
            {
                session.probed = now;
                // The last server is asked, so that the answer shows the
                // whole chain to be there.
                if session
                    .customer
                    .probe(route, session.terms.len() - 1)
                    .is_err()
                {
                    self.lost("the session failed");
                }
            }
        }
    }

    fn step_protocol(&mut self) {
        loop {
            let Some(session) = &mut self.session else {
                return;
            };
            let Some(event) = session.customer.poll_event() else {
                return;
            };
            if let (Some(builder), Some(market)) = (&mut session.builder, &self.market) {
                // The slot, where it is known. In a test Market, which
                // has none, the wallet's serves: it matters there only
                // to how long a link description is good.
                let now = match market.chain.slot() {
                    0 => self
                        .wallet
                        .as_ref()
                        .map_or(0, |w| w.slot.load(Ordering::Relaxed)),
                    slot => slot,
                };
                match builder.handle_event(&mut session.customer, &event, &*market.chain, now) {
                    Progress::NotMine => {}
                    Progress::Working => continue,
                    Progress::Failed(e) => {
                        return self.lost(&format!("no chain could be built: {e}"));
                    }
                    Progress::Built(chain) => {
                        // The two sellers found described themselves on
                        // the way. The guard is asked now.
                        let wallet = self.wallet.as_ref();
                        let relay = &chain.relay.services;
                        let proxy = &chain.proxy.services;
                        let terms = terms_of(relay, relay.relay_price, wallet).and_then(|r| {
                            let price = proxy.relay_price.max(proxy.proxy_price);
                            Ok((r, terms_of(proxy, price, wallet)?))
                        });
                        match terms {
                            Ok((relay, proxy)) => {
                                session.terms[1] = relay;
                                session.terms[2] = proxy;
                            }
                            Err(why) => return self.unusable(why),
                        }
                        session.route = Some(chain.route);
                        if session
                            .customer
                            .send(chain.route, 0, &Message::ServicesGet)
                            .is_err()
                        {
                            return self.lost("the session failed");
                        }
                        session.built = Some(chain);
                        continue;
                    }
                }
            }
            match event {
                Event::Extended { route, hops } => {
                    if session
                        .customer
                        .send(route, hops - 1, &Message::ServicesGet)
                        .is_err()
                    {
                        return self.lost("the session failed");
                    }
                }
                Event::Message {
                    route,
                    hop,
                    message,
                } => {
                    match *message {
                        Message::Error {
                            code: ErrorCode::BadTicket,
                            ..
                        } => {
                            return self.unusable(
                                "the server refused a ticket: the deposit may not cover it",
                            );
                        }
                        Message::Error {
                            code: ErrorCode::Unpaid,
                            ..
                        } => return self.lost("the server says it has not been paid"),
                        Message::Error {
                            code: ErrorCode::NoSuchTarget | ErrorCode::ExtendFailed,
                            ..
                        } => {
                            return self.lost("a server on the chain could not reach the next");
                        }
                        _ => {}
                    }
                    // The guard of a chain from the Market describes
                    // itself last, and with that the chain is ready.
                    if let (Message::Services(d), Some(chain)) = (&*message, &session.built) {
                        let authentic = hop == 0
                            && d.signing_digest::<Sha2>().is_ok_and(|digest| {
                                verify(&chain.guard_key, &digest, &d.signature)
                            });
                        if !authentic {
                            return self.unusable("the server's description is not authentic");
                        }
                        if d.roles & ROLE_RELAY == 0 {
                            return self.unusable("the server does not relay");
                        }
                        match terms_of(d, d.relay_price, self.wallet.as_ref()) {
                            Ok(terms) => session.terms[0] = terms,
                            Err(why) => return self.unusable(why),
                        }
                        session.ready = true;
                        self.state = State::Connected;
                        self.retry_delay = Duration::from_secs(1);
                        self.chains_built += 1;
                        continue;
                    }
                    // Anything else is unasked for and ignored.
                    if let Message::Services(d) = *message {
                        let Some(record) = self.chain.get(hop) else {
                            continue;
                        };
                        let last = hop + 1 == self.chain.len();
                        // With no Medallion to check against, the
                        // descriptor must be signed by the continuity key
                        // the contact record vouches for.
                        let authentic = d.continuity_key == record.continuity_key
                            && d.signing_digest::<Sha2>().is_ok_and(|digest| {
                                verify(&record.continuity_key, &digest, &d.signature)
                            });
                        if !authentic {
                            return self.unusable("the server's description is not authentic");
                        }
                        if last && d.roles & ROLE_PROXY == 0 {
                            return self.unusable("the server does not proxy");
                        }
                        if !last && d.roles & ROLE_RELAY == 0 {
                            return self.unusable("a server on the chain does not relay");
                        }
                        // A server that only passes cells on charges its
                        // relay price for them. The last one charges
                        // either, by what a cell carries.
                        let price = if last {
                            d.relay_price.max(d.proxy_price)
                        } else {
                            d.relay_price
                        };
                        match terms_of(&d, price, self.wallet.as_ref()) {
                            Ok(terms) => session.terms[hop] = terms,
                            Err(why) => return self.unusable(why),
                        }
                        if last {
                            session.ready = true;
                            self.state = State::Connected;
                            self.retry_delay = Duration::from_secs(1);
                        } else {
                            // On to the next. It is named to this one by
                            // its continuity key, which is also the key
                            // the session with it is made to.
                            let next = &self.chain[hop + 1];
                            let extended = session.customer.extend(
                                route,
                                Target::Address(next.continuity_key),
                                &next.continuity_key,
                                KeyType::Continuity,
                            );
                            if extended.is_err() {
                                return self.lost("the session failed");
                            }
                        }
                    }
                }
                Event::StreamConnected { stream, .. } => {
                    if let Some(local) = self
                        .by_stream
                        .get(&stream)
                        .and_then(|id| self.locals.get_mut(id))
                    {
                        local.connected = true;
                        self.totals.carried += 1;
                        let _ = local.to_local.send(ToLocal::Connected);
                    }
                }
                Event::StreamData { stream, data, .. } => {
                    if let Some(local) = self
                        .by_stream
                        .get(&stream)
                        .and_then(|id| self.locals.get(id))
                    {
                        self.totals.bytes_down += data.len() as u64;
                        // Credit is granted when the program has taken
                        // the data, not now.
                        let _ = local.to_local.send(ToLocal::Data(data));
                    }
                }
                Event::StreamEnded { stream, reason, .. } => {
                    if let Some(id) = self.by_stream.remove(&stream)
                        && let Some(local) = self.locals.remove(&id)
                    {
                        if local.connected {
                            let _ = local.to_local.send(ToLocal::End);
                        } else {
                            self.totals.refused += 1;
                            let _ = local.to_local.send(ToLocal::Refused(Some(reason)));
                        }
                    }
                }
                Event::StreamWritable { .. } => {}
                Event::Closed { broken, .. } => {
                    return self.lost(if broken {
                        "the route to the server was damaged"
                    } else {
                        "the server closed the route"
                    });
                }
            }
        }
    }

    /// Pays the server what it is owed and something ahead.
    ///
    /// The server allows a route some cells of credit. The client keeps
    /// what it has paid ahead of what it has used by half that
    /// allowance, and by a window of cells for each open stream, a
    /// ticket at a time, each worth the whole allowance on average. The
    /// half is for tickets delayed on the way. The windows are for what
    /// the server has sent and charged for and the client has yet to
    /// receive, which without them would run a server with a small
    /// allowance out of credit in the middle of a download. What is
    /// paid ahead is at risk if the server takes it and stops, and is
    /// small: a window is about a mebibyte.
    fn step_payment(&mut self) {
        let (Some(session), Some(wallet)) = (&mut self.session, &self.wallet) else {
            return;
        };
        let Some(route) = session.route else {
            return;
        };
        // What may be on its way to the client and not yet counted: a
        // server sends up to a window of cells on each stream before it
        // hears that they arrived, and charges for them as it sends.
        let in_flight = self.by_stream.len() as u128 * INITIAL_WINDOW as u128;
        // Each server is paid as soon as its terms are known, which for
        // the first is before the chain is whole: it carries the cells
        // that build the rest.
        for hop in 0..session.terms.len() {
            let Some(terms) = &session.terms[hop] else {
                continue;
            };
            // Amounts here are in 2^-20 of a base unit: the price of a
            // gibibyte is the price of 2^20 cells.
            let price = terms.price as u128;
            let allowance = (terms.credit_limit.max(64) as u128) * price;
            // At most a few a step, so that a mistake here cannot spend
            // a deposit in a moment.
            for _ in 0..4 {
                // Every cell on the link passes the first server, and
                // nearly every one passes the rest.
                let used = session.cells as u128 * price;
                if used + allowance / 2 + in_flight * price <= session.paid[hop] {
                    break;
                }
                let slot = wallet.slot.load(Ordering::Relaxed);
                if slot == 0 || session.customer.commitments(route, hop) == 0 {
                    // The slot is not known yet, or the server has sent
                    // nothing to make a ticket against. Both come soon.
                    break;
                }
                let worth = allowance.div_ceil(1 << 20).max(1);
                // A ticket's expected value is its face value times its
                // chance, which is (win_prob + 1) / 2^64.
                let face_value = ((worth << 64).div_ceil(terms.win_prob as u128 + 1))
                    .clamp(terms.face_value_min as u128, terms.face_value_max as u128)
                    as u64;
                let decay_start = slot + terms.slots_to_decay + SLOT_MARGIN;
                let ticket = session.customer.pay(
                    route,
                    hop,
                    &TicketTerms {
                        program: wallet.program,
                        recipient: terms.recipient,
                        face_value,
                        win_prob: terms.win_prob,
                        decay_start,
                        expiry: decay_start.max(slot + terms.slots_to_expiry + SLOT_MARGIN),
                    },
                );
                let Ok(ticket) = ticket else {
                    break;
                };
                let value = ticket.expected_value();
                session.paid[hop] += (value as u128) << 20;
                self.totals.tickets += 1;
                self.totals.paid += value;
                if value == 0 {
                    // The server's limits allow no ticket worth
                    // anything. Paying more of them will not help.
                    break;
                }
            }
        }
    }

    fn step_locals(&mut self) {
        // What the local connections report.
        loop {
            match self.events.try_recv() {
                Ok(FromLocal::Open {
                    id,
                    host,
                    port,
                    to_local,
                    upstream,
                }) => {
                    let begun = self
                        .session
                        .as_mut()
                        .filter(|s| s.ready)
                        .and_then(|s| Some((s.customer.begin(s.route?, &host, port), s)));
                    match begun {
                        Some((Ok(stream), _)) => {
                            self.by_stream.insert(stream, id);
                            self.locals.insert(
                                id,
                                Local {
                                    to_local,
                                    upstream,
                                    pending: Vec::new(),
                                    stream: Some(stream),
                                    connected: false,
                                    finished: false,
                                },
                            );
                        }
                        // No server, or a name that is not a host name.
                        _ => {
                            self.totals.refused += 1;
                            let _ = to_local.send(ToLocal::Refused(None));
                        }
                    }
                }
                Ok(FromLocal::Delivered { id }) => {
                    if let (Some(local), Some(session)) =
                        (self.locals.get(&id), self.session.as_mut())
                        && let (Some(stream), Some(route)) = (local.stream, session.route)
                    {
                        session.customer.stream_flushed(route, stream, 1);
                    }
                }
                Ok(FromLocal::Gone { id }) => {
                    if let Some(local) = self.locals.remove(&id)
                        && let Some(stream) = local.stream
                    {
                        self.by_stream.remove(&stream);
                        if let Some(session) = self.session.as_mut()
                            && let Some(route) = session.route
                        {
                            let _ = session.customer.stream_end(route, stream);
                        }
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        // What programs have sent.
        let Some(session) = self.session.as_mut() else {
            return;
        };
        let Some(route) = session.route else {
            return;
        };
        let mut ended = Vec::new();
        for (id, local) in &mut self.locals {
            let Some(stream) = local.stream.filter(|_| local.connected) else {
                continue;
            };
            loop {
                if local.pending.is_empty() {
                    match local.upstream.try_recv() {
                        Ok(data) => local.pending = data,
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            local.finished = true;
                            break;
                        }
                    }
                }
                match session.customer.stream_send(route, stream, &local.pending) {
                    Ok(taken) => {
                        self.totals.bytes_up += taken as u64;
                        local.pending.drain(..taken);
                        if !local.pending.is_empty() {
                            // The stream's window is full.
                            break;
                        }
                    }
                    Err(_) => {
                        local.finished = true;
                        local.pending.clear();
                        break;
                    }
                }
            }
            if local.finished && local.pending.is_empty() {
                ended.push((*id, stream));
            }
        }
        for (id, stream) in ended {
            // The program closed. The stream ends, and with it whatever
            // the far side had still to say: this protocol's streams do
            // not close one direction at a time.
            let _ = session.customer.stream_end(route, stream);
            self.by_stream.remove(&stream);
            if let Some(local) = self.locals.remove(&id) {
                let _ = local.to_local.send(ToLocal::End);
            }
        }
    }
}
