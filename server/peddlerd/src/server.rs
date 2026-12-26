//! The server's main loop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fsp_link::credentials::IceCredentials;
use fsp_link::direct::{
    Certificate, Dialer, LinkEvent, LinkId as WireLink, Listener, random_credentials,
};
use fsp_market::{Action as MemberAction, ChainView, Member};
use fsp_proto::crypto::keys::{ed25519_public, sign};
use fsp_proto::medallion::{HANDOVER_SLOTS, Network};
use fsp_seller::{AcceptAll, Action, Config, DepositView, LinkRequest, Position, Seller};
use fsp_wire::cell::{CELL_BODY_LEN, CELL_HEADER_LEN, CELL_LEN, CellKind};
use fsp_wire::contact::ContactRecord;
use fsp_wire::hash::Sha2;
use fsp_wire::link::{Candidate, CandidateKind, LinkDescription};
use fsp_wire::services::{
    ROLE_DIRECT, ROLE_OPEN_PROXY, ROLE_PROXY, ROLE_RELAY, ServiceDescriptor, WhitelistEntry,
};

use crate::OsEntropy;
use crate::egress::Egress;
use crate::market::Place;
use crate::payments::{PaymentOptions, Payments};
use crate::state::State;

/// Cells that may wait to be sent on one link before the server stops
/// taking data from the connections that feed it.
const OUTBOX_HIGH_WATER: usize = 2048;

/// How the server is to run.
#[derive(Debug, Clone)]
pub struct Options {
    /// The address and UDP port to listen on. It must be the address
    /// customers will send to, not a wildcard.
    pub listen: SocketAddr,
    /// The address to bind, where it differs from the one customers send
    /// to: behind a router or a cloud provider's address translation,
    /// customers send to the public address and the packets arrive at a
    /// private one. `None` binds `listen` itself.
    pub bind: Option<SocketAddr>,
    /// Whether to act as a proxy at all.
    pub proxy: bool,
    /// Whether to proxy to any host. If false, only to the whitelist.
    pub open_proxy: bool,
    /// Hosts a proxy that is not open will connect to.
    pub whitelist: Vec<WhitelistEntry>,
    /// Ports an open proxy will connect to. Empty means any.
    pub open_proxy_ports: Vec<u16>,
    /// Turns off the refusal of addresses that are not public. For tests
    /// on one machine only.
    pub allow_private: bool,
    /// The Solana slot to stamp on the contact record. A server that
    /// charges reads it from its node instead.
    pub slot: u64,
    /// How to charge. `None` charges nothing.
    pub payments: Option<PaymentOptions>,
    /// Other servers this one keeps a link to, so that a customer can
    /// have a route extended to them. This stands in for the links a
    /// position in the Market would give it.
    pub peers: Vec<ContactRecord>,
    /// The server's place in a test Market, if it has one. It then
    /// keeps links to the servers its routing table lists, answers
    /// customers that navigate, and makes links to other members at a
    /// customer's request.
    pub market: Option<Place>,
    /// Membership of a Market the server joins for itself. It makes its
    /// own Medallions, finds the Peddlers its table must list, and
    /// regenerates. Not to be combined with `market` or `peers`.
    pub member: Option<MemberOptions>,
}

/// How a server joins a Market.
#[derive(Clone)]
pub struct MemberOptions {
    /// The Market's parameters.
    pub network: Network,
    /// A member to join through. `None` founds a new Market.
    pub entry: Option<ContactRecord>,
    /// Where the slot and the block hashes come from.
    pub chain: Arc<dyn ChainView>,
}

impl std::fmt::Debug for MemberOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberOptions")
            .field("network", &self.network)
            .field("founds", &self.entry.is_none())
            .finish_non_exhaustive()
    }
}

/// Where a link's cells go.
#[derive(Debug, Clone, Copy)]
enum Wire {
    /// A link someone made to this server.
    Inbound(WireLink),
    /// The link this server keeps to the peer of this index.
    Peer(usize),
    /// A link this server made to another at a customer's request.
    Service(u64),
}

/// A link to another member of the Market, made for one customer's
/// route and closed when that route ends.
struct ServiceLink {
    /// The request it answers, until the seller has been told how the
    /// attempt ended.
    request: Option<LinkRequest>,
    /// The attempt it answers, if the server's own membership asked for
    /// it, until the member has been told how the attempt ended.
    member: Option<u64>,
    dialer: Dialer,
    /// The seller's number for the link, once it is up.
    link: Option<u32>,
    began: Instant,
    /// Set when the seller has asked for the link to be closed.
    closing: Option<Instant>,
}

/// How long a service link may take to come up.
const SERVICE_LINK_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the other end is given to open a link it has been described.
const DESCRIPTION_PATIENCE: Duration = Duration::from_secs(60);
/// How long a link that is being closed is kept so that what was sent on
/// it last can arrive.
const CLOSE_GRACE: Duration = Duration::from_secs(2);

fn candidate(address: SocketAddr) -> Candidate {
    Candidate {
        kind: CandidateKind::Host,
        address: match address.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        },
        port: address.port(),
    }
}

fn candidate_addr(candidate: &Candidate) -> SocketAddr {
    let v6 = std::net::Ipv6Addr::from(candidate.address);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, candidate.port)
}

fn credentials_of(description: &LinkDescription) -> Option<IceCredentials> {
    Some(IceCredentials {
        ufrag: String::from_utf8(description.ufrag.clone()).ok()?,
        pwd: String::from_utf8(description.pwd.clone()).ok()?,
    })
}

/// The contact record of a server with this state at this address.
pub fn contact_record(state: &State, address: SocketAddr, slot: u64) -> ContactRecord {
    let mut contact = ContactRecord {
        continuity_key: ed25519_public(&state.continuity_secret),
        address: candidate(address).address,
        port: address.port(),
        fingerprint: state.certificate.fingerprint(),
        knock: state.knock,
        issued: slot,
        signature: [0; 64],
    };
    contact.signature = sign(&state.continuity_secret, &contact.signing_digest::<Sha2>());
    contact
}

/// A server this one keeps a link to.
struct Peer {
    record: ContactRecord,
    /// The name customers extend a route to it by: its address in the
    /// Market, or its continuity key if it was named by hand.
    target: [u8; 32],
    dialer: Option<Dialer>,
    /// The seller's number for the link, once it is up.
    link: Option<u32>,
    began: Instant,
    retry_at: Instant,
    retry_delay: Duration,
}

/// How long a link to a peer may take to come up.
const PEER_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest wait between attempts to reach a peer.
const PEER_RETRY_MAX: Duration = Duration::from_secs(30);

fn socket_addr(record: &ContactRecord) -> SocketAddr {
    let v6 = std::net::Ipv6Addr::from(record.address);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, record.port)
}

/// A running server.
pub struct Server {
    listener: Listener,
    seller: Seller,
    egress: Egress,
    contact: ContactRecord,
    links: HashMap<WireLink, u32>,
    wire: HashMap<u32, Wire>,
    peers: Vec<Peer>,
    certificate: Certificate,
    /// The address others send to.
    public: SocketAddr,
    /// Credentials this server put in descriptions it offered, until
    /// the answer comes.
    offers: HashMap<LinkRequest, IceCredentials>,
    service: HashMap<u64, ServiceLink>,
    next_service: u64,
    /// This server's address in the Market, if it has a place.
    address: Option<[u8; 32]>,
    /// The server's membership of a Market it joined for itself.
    member: Option<Member>,
    chain: Option<Arc<dyn ChainView>>,
    /// The customer link by which the member navigates.
    way_in: Option<Dialer>,
    way_in_began: Instant,
    way_in_out: VecDeque<Box<[u8; CELL_LEN]>>,
    /// The link number under which the member is the server's own
    /// customer, once it has a table to start from.
    way_in_self: Option<u32>,
    /// What the server has answered on that link.
    way_in_back: VecDeque<Box<[u8; CELL_LEN]>>,
    /// Credentials for links the member has asked to have described.
    member_offers: HashMap<u64, IceCredentials>,
    /// Market links other Peddlers have been told they may open: the
    /// tag the listener knows each by, and the key that signed for it.
    awaited: HashMap<u64, [u8; 32]>,
    next_tag: u64,
    /// Links whose CONTROL cells are the member's.
    market_links: HashSet<u32>,
    /// The descriptor, to be signed again for each new position.
    descriptor: ServiceDescriptor,
    outbox: HashMap<u32, VecDeque<Box<[u8; CELL_LEN]>>>,
    /// For each link, how many cells at the front of its outbox are
    /// payment on its way back to the server before this one, which goes
    /// ahead of data.
    urgent: HashMap<u32, usize>,
    next_link: u32,
    winners: u64,
    payments: Option<Payments>,
    /// The origin of the time given to the seller.
    started: Instant,
    paused: bool,
    cells_in: u64,
    cells_out: u64,
}

/// Most links held at once.
const MAX_LINKS: usize = 1024;

impl Server {
    /// Binds the socket and prepares to serve.
    ///
    /// With no payment options the server charges nothing and never
    /// looks at Solana.
    pub fn start(state: &State, options: &Options) -> io::Result<Self> {
        let payments = match &options.payments {
            Some(payment) => {
                let secret = crate::payments::recipient_secret(state)?;
                Some(
                    Payments::start(payment.clone(), state.dir(), secret)
                        .map_err(io::Error::other)?,
                )
            }
            None => None,
        };
        let slot = payments.as_ref().map_or(options.slot, Payments::slot);
        let certificate = fsp_link::direct::Certificate::from_der(
            state.certificate.certificate_der().to_vec(),
            state.certificate.private_key_der().to_vec(),
        );
        let listener = Listener::bind(
            options.bind.unwrap_or(options.listen),
            certificate.clone(),
            state.knock,
        )
        .map_err(io::Error::other)?;
        // The contact record carries the address customers send to. With
        // a port left to the system, that is the port that was bound.
        let local = match options.bind {
            Some(_) => options.listen,
            None => listener.local_addr(),
        };
        let continuity_key = ed25519_public(&state.continuity_secret);

        let contact = contact_record(state, local, slot);

        let mut roles = ROLE_RELAY | ROLE_DIRECT;
        if options.proxy {
            roles |= ROLE_PROXY;
            if options.open_proxy {
                roles |= ROLE_OPEN_PROXY;
            }
        }
        let mut descriptor = ServiceDescriptor {
            roles,
            continuity_key,
            recipient: payments
                .as_ref()
                .map_or([0; 32], |p| p.recipient().to_bytes()),
            programs: payments
                .iter()
                .map(|p| p.options().program.to_bytes())
                .collect(),
            mint: payments
                .as_ref()
                .map_or([0; 32], |p| p.options().mint.to_bytes()),
            relay_price: payments.as_ref().map_or(0, |p| p.options().price),
            proxy_price: payments.as_ref().map_or(0, |p| p.options().price),
            face_value_min: 0,
            face_value_max: u64::MAX,
            win_prob_min: payments.as_ref().map_or(0, |p| p.options().win_prob_min),
            min_slots_to_decay: payments
                .as_ref()
                .map_or(0, |p| p.options().min_slots_to_decay),
            min_slots_to_expiry: payments
                .as_ref()
                .map_or(0, |p| p.options().min_slots_to_expiry),
            min_escrow: payments.as_ref().map_or(0, |p| p.options().min_escrow),
            credit_limit: payments.as_ref().map_or(0, |p| p.options().credit_limit),
            contact: Some(contact),
            whitelist: if options.proxy && !options.open_proxy {
                options.whitelist.clone()
            } else {
                vec![]
            },
            signature: [0; 64],
        };
        // A member of the Market signs its descriptor with its Medallion
        // key, which is the key a customer that navigated to it has
        // checked. A server with no position has no such key. Its
        // descriptor is signed by the continuity key, which is the key a
        // customer holding its contact record already trusts.
        let digest = descriptor
            .signing_digest::<Sha2>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let signer = options
            .market
            .as_ref()
            .map_or(&state.continuity_secret, |place| &place.medallion_secret);
        descriptor.signature = sign(signer, &digest);

        let deposits: Box<dyn DepositView> = match &payments {
            Some(payments) => payments.view(),
            None => Box::new(AcceptAll),
        };
        let unsigned = descriptor.clone();
        let mut seller = Seller::new(
            Config {
                continuity_secret: state.continuity_secret,
                medallion_secret: options.market.as_ref().map(|p| p.medallion_secret),
                descriptor,
                open_proxy_ports: options.open_proxy_ports.clone(),
                burn_rate_max: 2_000,
            },
            Box::new(OsEntropy),
            deposits,
        );
        seller.set_slot(slot);
        if let Some(place) = &options.market {
            seller.set_position(Some(place.position.clone()));
        }
        let new_peer = |record: ContactRecord, target: [u8; 32]| Peer {
            record,
            target,
            dialer: None,
            link: None,
            began: Instant::now(),
            retry_at: Instant::now(),
            retry_delay: Duration::from_secs(1),
        };
        let mut peers: Vec<Peer> = options
            .peers
            .iter()
            .map(|record| new_peer(*record, record.continuity_key))
            .collect();
        for neighbor in options.market.iter().flat_map(|p| &p.neighbors) {
            peers.push(new_peer(neighbor.record, neighbor.address));
        }

        Ok(Self {
            listener,
            seller,
            egress: Egress::new(options.allow_private),
            contact,
            links: HashMap::new(),
            wire: HashMap::new(),
            peers,
            certificate,
            public: local,
            offers: HashMap::new(),
            service: HashMap::new(),
            next_service: 0,
            address: options.market.as_ref().map(Place::address),
            member: options.member.as_ref().map(|m| {
                Member::new(
                    fsp_market::Config {
                        network: m.network,
                        handover_slots: HANDOVER_SLOTS,
                        continuity_secret: state.continuity_secret,
                        entry: m.entry,
                        contact: Some(contact),
                    },
                    Box::new(OsEntropy),
                    Box::new(OsEntropy),
                )
            }),
            chain: options.member.as_ref().map(|m| m.chain.clone()),
            way_in: None,
            way_in_began: Instant::now(),
            way_in_out: VecDeque::new(),
            way_in_self: None,
            way_in_back: VecDeque::new(),
            member_offers: HashMap::new(),
            awaited: HashMap::new(),
            next_tag: 0,
            market_links: HashSet::new(),
            descriptor: unsigned,
            outbox: HashMap::new(),
            urgent: HashMap::new(),
            next_link: 1,
            winners: 0,
            payments,
            started: Instant::now(),
            paused: false,
            cells_in: 0,
            cells_out: 0,
        })
    }

    /// The signed contact record customers connect with.
    pub fn contact(&self) -> &ContactRecord {
        &self.contact
    }

    /// The address the server is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr()
    }

    /// Links now up.
    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    /// Peers this server keeps links to, and how many of those links
    /// are up.
    pub fn peers(&self) -> (usize, usize) {
        (
            self.peers.len(),
            self.peers.iter().filter(|p| p.link.is_some()).count(),
        )
    }

    /// Keeps the links to peers: starts them, takes what arrives on
    /// them, and starts them again when they fail.
    fn step_peers(&mut self) {
        for index in 0..self.peers.len() {
            let peer = &mut self.peers[index];
            let now = Instant::now();
            if peer.dialer.is_none() && now >= peer.retry_at {
                let record = &peer.record;
                peer.dialer =
                    Dialer::connect(socket_addr(record), record.fingerprint, record.knock).ok();
                peer.began = now;
            }
            let Some(dialer) = &mut peer.dialer else {
                continue;
            };
            let mut lost = peer.link.is_none() && peer.began.elapsed() > PEER_TIMEOUT;
            match dialer.step(Duration::ZERO) {
                Ok(events) => {
                    for event in events {
                        match event {
                            LinkEvent::Opened(_) => {
                                let n = self.next_link;
                                self.next_link += 1;
                                peer.link = Some(n);
                                peer.retry_delay = Duration::from_secs(1);
                                self.wire.insert(n, Wire::Peer(index));
                                self.seller.link_up(n, true);
                                self.seller.set_target(peer.target, n);
                            }
                            LinkEvent::Message(_, data) => {
                                if let (Some(n), Ok(cell)) =
                                    (peer.link, <&[u8; CELL_LEN]>::try_from(&data[..]))
                                {
                                    self.cells_in += 1;
                                    self.seller.handle_cell(n, cell);
                                }
                            }
                            LinkEvent::Closed(_) => lost = true,
                        }
                    }
                }
                Err(_) => lost = true,
            }
            if lost {
                peer.dialer = None;
                peer.retry_at = Instant::now() + peer.retry_delay;
                peer.retry_delay = (peer.retry_delay * 2).min(PEER_RETRY_MAX);
                if let Some(n) = peer.link.take() {
                    self.wire.remove(&n);
                    self.outbox.remove(&n);
                    self.urgent.remove(&n);
                    self.seller.link_down(n);
                }
            }
        }
    }

    /// This server's address in the Market, if it has a place in one.
    pub fn market_address(&self) -> Option<[u8; 32]> {
        self.address
    }

    /// Links this server has made to other members for customers'
    /// routes and still holds.
    pub fn service_links(&self) -> usize {
        self.service.values().filter(|s| s.link.is_some()).count()
    }

    /// This end's description for a link: the standing certificate, new
    /// credentials, and the address others send to.
    fn describe(&self, credentials: &IceCredentials) -> LinkDescription {
        LinkDescription {
            fingerprint: self.certificate.fingerprint(),
            ufrag: credentials.ufrag.clone().into_bytes(),
            pwd: credentials.pwd.clone().into_bytes(),
            candidates: vec![candidate(self.public)],
        }
    }

    /// Prepares one end of a link another member will open, or that this
    /// server will open once the other end has answered.
    fn on_describe(
        &mut self,
        request: LinkRequest,
        remote: Option<LinkDescription>,
        market: Option<[u8; 32]>,
    ) {
        let Ok(ours) = random_credentials() else {
            return;
        };
        match remote {
            // This server offers and will call. Nothing can arrive yet.
            None => {
                self.offers.insert(request, ours.clone());
            }
            // The other end offered and will call. Be ready for it, and
            // for no one else: the caller must hold the certificate the
            // offer named.
            Some(remote) => {
                let Some(theirs) = credentials_of(&remote) else {
                    return;
                };
                let tag = self.next_tag;
                self.next_tag += 1;
                if let Some(signer) = market {
                    self.awaited.insert(tag, signer);
                }
                if !self.listener.expect(
                    tag,
                    ours.clone(),
                    theirs,
                    remote.fingerprint,
                    DESCRIPTION_PATIENCE,
                ) {
                    return;
                }
            }
        }
        let description = self.describe(&ours);
        self.seller.description_ready(request, description);
    }

    /// Calls the member that answered an offer.
    fn on_complete(&mut self, request: LinkRequest, remote: &LinkDescription) {
        let dialer = self.offers.remove(&request).and_then(|ours| {
            let theirs = credentials_of(remote)?;
            // Every member of a test Market is reached at the one
            // address it listens on.
            let address = candidate_addr(remote.candidates.first()?);
            Dialer::connect_described(address, remote.fingerprint, ours, theirs, &self.certificate)
                .ok()
        });
        let Some(dialer) = dialer else {
            return self.seller.service_link_failed(request);
        };
        self.service.insert(
            self.next_service,
            ServiceLink {
                request: Some(request),
                member: None,
                dialer,
                link: None,
                began: Instant::now(),
                closing: None,
            },
        );
        self.next_service += 1;
    }

    /// Keeps the links made for customers' routes: brings them up, takes
    /// what arrives on them, and drops those that have failed or closed.
    fn step_service(&mut self) {
        let ids: Vec<u64> = self.service.keys().copied().collect();
        let mut arrived: Vec<(u32, Box<[u8; CELL_LEN]>)> = Vec::new();
        for id in ids {
            let service = self.service.get_mut(&id).expect("listed");
            let mut lost = service.link.is_none() && service.began.elapsed() > SERVICE_LINK_TIMEOUT;
            match service.dialer.step(Duration::ZERO) {
                Ok(events) => {
                    for event in events {
                        match event {
                            LinkEvent::Opened(_) => {
                                let n = self.next_link;
                                self.next_link += 1;
                                service.link = Some(n);
                                self.wire.insert(n, Wire::Service(id));
                                self.seller.link_up(n, true);
                                if let Some(request) = service.request.take() {
                                    self.seller.service_link_ready(request, n);
                                }
                                if let (Some(attempt), Some(member)) =
                                    (service.member.take(), &mut self.member)
                                {
                                    self.market_links.insert(n);
                                    member.dialed(attempt, Some(n));
                                }
                            }
                            LinkEvent::Message(_, data) => {
                                if let (Some(n), None, Ok(cell)) = (
                                    service.link,
                                    service.closing,
                                    <&[u8; CELL_LEN]>::try_from(&data[..]),
                                ) {
                                    self.cells_in += 1;
                                    arrived.push((n, Box::new(*cell)));
                                }
                            }
                            LinkEvent::Closed(_) => lost = true,
                        }
                    }
                }
                Err(_) => lost = true,
            }
            for (n, cell) in arrived.drain(..) {
                self.deliver(n, &cell);
            }
            let service = self.service.get_mut(&id).expect("listed");
            // A link being closed goes once its last cells have had
            // time to arrive.
            let emptied = service
                .link
                .is_none_or(|n| self.outbox.get(&n).is_none_or(VecDeque::is_empty));
            let closed = service
                .closing
                .is_some_and(|since| since.elapsed() > CLOSE_GRACE && emptied);
            if lost || closed {
                let service = self.service.remove(&id).expect("listed");
                if let Some(request) = service.request {
                    self.seller.service_link_failed(request);
                }
                if let (Some(attempt), Some(member)) = (service.member, &mut self.member) {
                    member.dialed(attempt, None);
                }
                if let Some(n) = service.link {
                    self.wire.remove(&n);
                    self.outbox.remove(&n);
                    self.urgent.remove(&n);
                    // The seller has already forgotten a link it asked
                    // to have closed.
                    if service.closing.is_none() {
                        self.seller.link_down(n);
                    }
                    if self.market_links.remove(&n)
                        && let Some(member) = &mut self.member
                    {
                        member.link_down(n);
                    }
                }
            }
        }
    }

    /// Gives a cell from a link to whichever part of the server it is
    /// for: CONTROL cells on a Market link to the member, and the rest
    /// to the seller.
    fn deliver(&mut self, link: u32, cell: &[u8; CELL_LEN]) {
        if cell[4] == CellKind::Control as u8 {
            if self.market_links.contains(&link)
                && let (Some(member), Some(chain)) = (&mut self.member, &self.chain)
                && let Ok(body) = <&[u8; CELL_BODY_LEN]>::try_from(&cell[CELL_HEADER_LEN..])
            {
                member.control(link, body, &**chain);
            }
            return;
        }
        self.seller.handle_cell(link, cell);
    }

    /// One line on the server's membership of the Market, for reports.
    pub fn membership(&self) -> Option<String> {
        self.member.as_ref().map(Member::summary)
    }

    /// The addresses the server's routing table lists, if it has joined
    /// a Market for itself.
    pub fn listed(&self) -> Vec<[u8; 32]> {
        self.member.as_ref().map(Member::listed).unwrap_or_default()
    }

    /// Runs the server's membership of the Market: gives it the time and
    /// what arrived on its customer link, and does what it asks.
    fn step_member(&mut self) {
        let (Some(mut member), Some(chain)) = (self.member.take(), self.chain.clone()) else {
            return;
        };
        let slot = chain.slot();
        if self.payments.is_none() {
            self.seller.set_slot(slot);
        }
        member.tick(slot, &*chain);

        let mut down = false;
        if let Some(dialer) = &mut self.way_in {
            match dialer.step(Duration::ZERO) {
                Ok(events) => {
                    for event in events {
                        match event {
                            LinkEvent::Opened(_) => member.way_in_up(),
                            LinkEvent::Message(_, data) => {
                                if let Ok(cell) = <&[u8; CELL_LEN]>::try_from(&data[..]) {
                                    member.way_in_cell(cell, &*chain);
                                }
                            }
                            LinkEvent::Closed(_) => down = true,
                        }
                    }
                }
                Err(_) => down = true,
            }
            down |= !dialer.is_open() && self.way_in_began.elapsed() > PEER_TIMEOUT;
        }
        if self.way_in_self.is_some() {
            while let Some(cell) = self.way_in_back.pop_front() {
                member.way_in_cell(&cell, &*chain);
            }
        }
        if down {
            self.way_in = None;
            self.way_in_out.clear();
            member.way_in_down();
        }

        while let Some(action) = member.poll_action() {
            match action {
                MemberAction::Targets(targets) => {
                    self.seller.clear_targets();
                    for (address, link) in targets {
                        self.seller.set_target(address, link);
                    }
                }
                MemberAction::WayInSelf => {
                    self.way_in = None;
                    self.way_in_out.clear();
                    self.way_in_back.clear();
                    if let Some(old) = self.way_in_self.take() {
                        self.seller.link_down(old);
                    }
                    let n = self.next_link;
                    self.next_link += 1;
                    self.seller.link_up(n, false);
                    self.way_in_self = Some(n);
                }
                MemberAction::ConnectWayIn(record) => {
                    if let Some(old) = self.way_in_self.take() {
                        self.seller.link_down(old);
                    }
                    self.way_in_back.clear();
                    self.way_in_out.clear();
                    self.way_in_began = Instant::now();
                    self.way_in =
                        Dialer::connect(socket_addr(&record), record.fingerprint, record.knock)
                            .ok();
                    if self.way_in.is_none() {
                        member.way_in_down();
                    }
                }
                MemberAction::WayInCell(cell) => match self.way_in_self {
                    Some(link) => self.seller.handle_cell(link, &cell),
                    None => self.way_in_out.push_back(cell),
                },
                MemberAction::Describe { id } => {
                    if let Ok(ours) = random_credentials() {
                        let description = self.describe(&ours);
                        self.member_offers.insert(id, ours);
                        member.described(id, description);
                    }
                }
                MemberAction::Dial { id, remote } => {
                    let dialer = self.member_offers.remove(&id).and_then(|ours| {
                        let theirs = credentials_of(&remote)?;
                        let address = candidate_addr(remote.candidates.first()?);
                        Dialer::connect_described(
                            address,
                            remote.fingerprint,
                            ours,
                            theirs,
                            &self.certificate,
                        )
                        .ok()
                    });
                    match dialer {
                        Some(dialer) => {
                            self.service.insert(
                                self.next_service,
                                ServiceLink {
                                    request: None,
                                    member: Some(id),
                                    dialer,
                                    link: None,
                                    began: Instant::now(),
                                    closing: None,
                                },
                            );
                            self.next_service += 1;
                        }
                        None => member.dialed(id, None),
                    }
                }
                MemberAction::Forget { id } => {
                    self.member_offers.remove(&id);
                    self.service.retain(|_, s| s.member != Some(id));
                }
                MemberAction::Send { link, cell } => {
                    if self.wire.contains_key(&link) {
                        self.outbox.entry(link).or_default().push_back(cell);
                    }
                }
                MemberAction::Close { link } => {
                    // What is queued on it, a farewell among it, still
                    // goes. The seller and the member are done with it.
                    self.market_links.remove(&link);
                    self.seller.link_down(link);
                    for service in self.service.values_mut() {
                        if service.link == Some(link) {
                            service.closing = Some(Instant::now());
                        }
                    }
                }
                MemberAction::Install(position) => {
                    let mut descriptor = self.descriptor.clone();
                    if let Ok(digest) = descriptor.signing_digest::<Sha2>() {
                        descriptor.signature = sign(&position.medallion_secret, &digest);
                    }
                    self.seller
                        .set_identity(Some(position.medallion_secret), descriptor);
                    self.seller.clear_targets();
                    for (address, link) in &position.targets {
                        self.seller.set_target(*address, *link);
                    }
                    self.address = position.founding.address::<Sha2>().ok();
                    self.seller.set_position(Some(Position {
                        founding: position.founding,
                        current: position.current,
                        continuity: position.continuity,
                        table: position.table,
                    }));
                }
                MemberAction::Vacate => {
                    self.address = None;
                    self.seller.clear_targets();
                    self.seller.set_position(None);
                }
            }
        }

        if let Some(dialer) = &mut self.way_in {
            while let Some(cell) = self.way_in_out.front() {
                match dialer.send(&cell[..]) {
                    Ok(true) => {
                        self.way_in_out.pop_front();
                    }
                    _ => break,
                }
            }
        }
        self.member = Some(member);
    }

    /// Routes now open.
    pub fn route_count(&self) -> usize {
        self.seller.route_count()
    }

    /// Proxied connections, open or being opened.
    pub fn connection_count(&self) -> usize {
        self.egress.len()
    }

    /// Whether the server is refusing new customers.
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// Pauses or resumes. A paused server takes no new links. Those it
    /// has are served until their customers leave.
    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
        self.listener
            .set_max_links(if paused { 0 } else { MAX_LINKS });
    }

    /// Cells received and sent since the server started.
    pub fn cells(&self) -> (u64, u64) {
        (self.cells_in, self.cells_out)
    }

    /// How long the server has been running.
    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    /// Winning tickets seen since the server started.
    pub fn winners(&self) -> u64 {
        self.winners
    }

    /// The server's payments, if it charges.
    pub fn payments(&self) -> Option<&Payments> {
        self.payments.as_ref()
    }

    /// Runs the loop once, waiting at most `max_wait` for something to
    /// arrive.
    pub fn step(&mut self, max_wait: Duration) -> io::Result<()> {
        // While connections are active, their threads report over a
        // channel that the socket wait does not watch, so keep the wait
        // short.
        let wait = if self.egress.is_empty() {
            max_wait
        } else {
            max_wait.min(Duration::from_millis(1))
        };
        // A route that is burning has a cell due at a known time.
        // Nor does it watch the sockets of links to peers. With one up,
        // cells may arrive on it at any moment.
        let wait = if self.peers.iter().any(|p| p.link.is_some())
            || !self.service.is_empty()
            || self.member.is_some()
        {
            wait.min(Duration::from_millis(1))
        } else {
            wait
        };
        let now = self.started.elapsed().as_micros() as u64;
        let wait = match self.seller.next_tick() {
            Some(due) => wait.min(Duration::from_micros(due.saturating_sub(now))),
            None => wait,
        };
        for event in self.listener.step(wait).map_err(io::Error::other)? {
            match event {
                LinkEvent::Opened(id) => {
                    let n = self.next_link;
                    self.next_link += 1;
                    self.links.insert(id, n);
                    self.wire.insert(n, Wire::Inbound(id));
                    self.seller.link_up(n, false);
                    // A link another Peddler was told it may open.
                    let signer = self.listener.tag(id).and_then(|t| self.awaited.remove(&t));
                    if let (Some(signer), Some(member)) = (signer, &mut self.member) {
                        self.market_links.insert(n);
                        member.inbound(n, signer);
                    }
                }
                LinkEvent::Message(id, data) => {
                    // Anything that is not exactly one cell is ignored.
                    if let (Some(&n), Ok(cell)) =
                        (self.links.get(&id), <&[u8; CELL_LEN]>::try_from(&data[..]))
                    {
                        self.cells_in += 1;
                        self.deliver(n, cell);
                    }
                }
                LinkEvent::Closed(id) => {
                    if let Some(n) = self.links.remove(&id) {
                        self.wire.remove(&n);
                        self.outbox.remove(&n);
                        self.urgent.remove(&n);
                        self.seller.link_down(n);
                        if self.market_links.remove(&n)
                            && let Some(member) = &mut self.member
                        {
                            member.link_down(n);
                        }
                    }
                }
            }
        }

        self.step_peers();
        self.step_service();
        self.step_member();

        if let Some(payments) = &self.payments {
            self.seller.set_slot(payments.slot());
        }
        self.seller.tick(self.started.elapsed().as_micros() as u64);

        // Take data from connections only while no link is badly behind.
        if self.outbox.values().all(|q| q.len() < OUTBOX_HIGH_WATER) {
            self.egress.poll(&mut self.seller);
        }

        while let Some(action) = self.seller.poll_action() {
            match action {
                Action::Send { link, cell } => {
                    if self.way_in_self == Some(link) {
                        self.way_in_back.push_back(cell);
                    } else if self.wire.contains_key(&link) {
                        let queue = self.outbox.entry(link).or_default();
                        if cell[4] == CellKind::Ratchet as u8 {
                            // A customer's ticket for the server at the
                            // other end of this link, sent by way of
                            // this one. Behind a full queue of data it
                            // would arrive after that server had carried
                            // the data unpaid and given the customer up.
                            // It is no part of the route's chained
                            // encryption, so it may overtake.
                            let ahead = self.urgent.entry(link).or_default();
                            queue.insert(*ahead, cell);
                            *ahead += 1;
                        } else {
                            queue.push_back(cell);
                        }
                    }
                }
                Action::Connect { stream, host, port } => self.egress.connect(stream, host, port),
                Action::Write { stream, data } => self.egress.write(stream, data),
                Action::Shutdown { stream } => self.egress.shutdown(stream),
                Action::Writable { stream } => self.egress.resume(stream, &mut self.seller),
                Action::Describe {
                    request,
                    remote,
                    market,
                } => self.on_describe(request, remote, market),
                Action::CompleteLink { request, remote } => self.on_complete(request, &remote),
                Action::CloseLink { link } => {
                    for service in self.service.values_mut() {
                        if service.link == Some(link) {
                            service.closing = Some(Instant::now());
                        }
                    }
                }
                Action::AbandonLink { request } => {
                    self.offers.remove(&request);
                    self.service.retain(|_, s| s.request != Some(request));
                }
                Action::Winner { ticket, rand } => {
                    self.winners += 1;
                    // A server that charges nothing has no use for one.
                    if let Some(payments) = &self.payments {
                        payments.won(&ticket, rand);
                    }
                }
            }
        }

        for (link, queue) in self.outbox.iter_mut() {
            let Some(&wire) = self.wire.get(link) else {
                continue;
            };
            while let Some(cell) = queue.front() {
                let sent = match wire {
                    Wire::Inbound(id) => self.listener.send(id, &cell[..]),
                    Wire::Peer(index) => match &mut self.peers[index].dialer {
                        Some(dialer) => dialer.send(&cell[..]),
                        None => Ok(false),
                    },
                    Wire::Service(id) => match self.service.get_mut(&id) {
                        Some(service) => service.dialer.send(&cell[..]),
                        None => Ok(false),
                    },
                };
                match sent {
                    Ok(true) => {
                        self.cells_out += 1;
                        queue.pop_front();
                        if let Some(ahead) = self.urgent.get_mut(link) {
                            *ahead = ahead.saturating_sub(1);
                        }
                    }
                    // The link's buffer is full. Try again next time.
                    Ok(false) => break,
                    Err(_) => {
                        queue.clear();
                        self.urgent.remove(link);
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}
