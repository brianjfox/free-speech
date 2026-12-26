//! Runs nodes in one process over in-memory links, for tests.
//!
//! Links here deliver cells reliably and in order, as real links do, and
//! nothing else about them is real: there is no network, no delay, and no
//! clock. A test builds a [`Network`], adds sellers and customers, joins
//! them with links, and calls [`Network::run`] to deliver cells until
//! nothing is left to deliver.

use std::collections::{HashMap, VecDeque};

use fsp_customer::{Customer, Event};
use fsp_proto::crypto::keys::{ed25519_public, sign};
use fsp_proto::entropy::TestEntropy;
use fsp_seller::{AcceptAll, Config, DepositView, LinkRequest, Seller, StreamRef};
use fsp_wire::cell::CELL_LEN;
use fsp_wire::hash::Sha2;
use fsp_wire::link::LinkDescription;
use fsp_wire::message::EndReason;
use fsp_wire::services::{ROLE_OPEN_PROXY, ROLE_PROXY, ROLE_RELAY, ServiceDescriptor};
use fsp_wire::ticket::Ticket;

/// Index of a node in a [`Network`].
pub type NodeId = usize;

/// A node.
#[allow(clippy::large_enum_variant)]
pub enum Node {
    /// A seller.
    Seller(Seller),
    /// A customer.
    Customer(Customer),
}

/// What a proxy in the simulation connects streams to.
pub trait Internet {
    /// Decides the result of a connection attempt.
    fn connect(&mut self, host: &str, port: u16) -> Result<(), EndReason>;
    /// Takes bytes sent to a host and returns the bytes it answers with.
    fn exchange(&mut self, host: &str, data: &[u8]) -> Vec<u8>;
}

/// An internet in which every host accepts connections and echoes what it
/// is sent, except hosts under `invalid`, which do not resolve.
#[derive(Debug, Default)]
pub struct EchoInternet;

impl Internet for EchoInternet {
    fn connect(&mut self, host: &str, _port: u16) -> Result<(), EndReason> {
        if host.ends_with(".invalid") {
            Err(EndReason::NotFound)
        } else {
            Ok(())
        }
    }

    fn exchange(&mut self, _host: &str, data: &[u8]) -> Vec<u8> {
        data.to_vec()
    }
}

/// A cell on its way from one node to another.
struct InFlight {
    to: NodeId,
    link: u32,
    cell: Box<[u8; CELL_LEN]>,
}

/// What a tap may do with a cell.
pub enum Verdict {
    /// Deliver it, possibly altered.
    Deliver,
    /// Drop it.
    Drop,
}

/// A function that sees every cell before it is delivered: sender,
/// receiver, and the cell, which it may alter.
pub type Tap = Box<dyn FnMut(NodeId, NodeId, &mut [u8; CELL_LEN]) -> Verdict>;

/// A set of nodes and the links between them.
pub struct Network {
    /// The nodes.
    pub nodes: Vec<Node>,
    /// For each node, its links: local link number to (peer, peer's number
    /// for the same link).
    links: Vec<HashMap<u32, (NodeId, u32)>>,
    /// The last link number each node used. Numbers are not reused.
    last_link: Vec<u32>,
    queue: VecDeque<(NodeId, InFlight)>,
    /// Events from customers, in order.
    pub events: Vec<(NodeId, Event)>,
    /// Winning tickets found by sellers.
    pub winners: Vec<(NodeId, Ticket, [u8; 32])>,
    internet: Box<dyn Internet>,
    stream_hosts: HashMap<(NodeId, StreamRef), String>,
    tap: Option<Tap>,
    /// Makes every attempt to form a service link fail, as two sellers
    /// behind unfriendly address translators would.
    pub refuse_links: bool,
    /// Cells delivered so far.
    pub delivered: u64,
}

impl Default for Network {
    fn default() -> Self {
        Self::new()
    }
}

impl Network {
    /// Creates an empty network whose internet echoes.
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            links: Vec::new(),
            last_link: Vec::new(),
            queue: VecDeque::new(),
            events: Vec::new(),
            winners: Vec::new(),
            internet: Box::new(EchoInternet),
            stream_hosts: HashMap::new(),
            tap: None,
            refuse_links: false,
            delivered: 0,
        }
    }

    /// Replaces the internet that proxies connect to.
    pub fn set_internet(&mut self, internet: Box<dyn Internet>) {
        self.internet = internet;
    }

    /// Installs a tap on every link.
    pub fn set_tap(&mut self, tap: Tap) {
        self.tap = Some(tap);
    }

    /// Adds a seller and returns its index.
    pub fn add_seller(&mut self, seller: Seller) -> NodeId {
        self.nodes.push(Node::Seller(seller));
        self.links.push(HashMap::new());
        self.last_link.push(0);
        self.nodes.len() - 1
    }

    /// Adds a customer and returns its index.
    pub fn add_customer(&mut self, customer: Customer) -> NodeId {
        self.nodes.push(Node::Customer(customer));
        self.links.push(HashMap::new());
        self.last_link.push(0);
        self.nodes.len() - 1
    }

    /// The seller at `node`. Panics if the node is a customer.
    pub fn seller(&mut self, node: NodeId) -> &mut Seller {
        match &mut self.nodes[node] {
            Node::Seller(s) => s,
            Node::Customer(_) => panic!("node {node} is a customer"),
        }
    }

    /// The customer at `node`. Panics if the node is a seller.
    pub fn customer(&mut self, node: NodeId) -> &mut Customer {
        match &mut self.nodes[node] {
            Node::Customer(c) => c,
            Node::Seller(_) => panic!("node {node} is a seller"),
        }
    }

    /// Joins two nodes with a link that `opener` opened. Returns each
    /// end's number for it: the opener's, then the other's.
    pub fn link(&mut self, opener: NodeId, other: NodeId) -> (u32, u32) {
        self.last_link[opener] += 1;
        let a = self.last_link[opener];
        self.last_link[other] += 1;
        let b = self.last_link[other];
        self.links[opener].insert(a, (other, b));
        self.links[other].insert(b, (opener, a));
        for (node, link, opened) in [(opener, a, true), (other, b, false)] {
            match &mut self.nodes[node] {
                Node::Seller(s) => s.link_up(link, opened),
                Node::Customer(c) => c.link_up(link, opened),
            }
        }
        (a, b)
    }

    /// The number of links now up.
    pub fn link_count(&self) -> usize {
        self.links.iter().map(HashMap::len).sum::<usize>() / 2
    }

    /// Breaks a link, given one end of it.
    pub fn unlink(&mut self, node: NodeId, link: u32) {
        let Some((peer, peer_link)) = self.links[node].remove(&link) else {
            return;
        };
        self.links[peer].remove(&peer_link);
        for (n, l) in [(node, link), (peer, peer_link)] {
            match &mut self.nodes[n] {
                Node::Seller(s) => s.link_down(l),
                Node::Customer(c) => c.link_down(l),
            }
        }
    }

    /// Collects what a node wants done. Returns whether anything was.
    fn drain(&mut self, node: NodeId) -> bool {
        let mut busy = false;
        let mut pending_links: Vec<(NodeId, NodeId, LinkRequest)> = Vec::new();
        let mut closed_links: Vec<u32> = Vec::new();
        match &mut self.nodes[node] {
            Node::Customer(c) => {
                while let Some(fsp_customer::Action::Send { link, cell }) = c.poll_action() {
                    busy = true;
                    if let Some(&(to, peer_link)) = self.links[node].get(&link) {
                        self.queue.push_back((
                            node,
                            InFlight {
                                to,
                                link: peer_link,
                                cell,
                            },
                        ));
                    }
                }
                while let Some(event) = c.poll_event() {
                    busy = true;
                    self.events.push((node, event));
                }
            }
            Node::Seller(s) => {
                while let Some(action) = s.poll_action() {
                    busy = true;
                    match action {
                        fsp_seller::Action::Send { link, cell } => {
                            if let Some(&(to, peer_link)) = self.links[node].get(&link) {
                                self.queue.push_back((
                                    node,
                                    InFlight {
                                        to,
                                        link: peer_link,
                                        cell,
                                    },
                                ));
                            }
                        }
                        fsp_seller::Action::Connect { stream, host, port } => {
                            match self.internet.connect(&host, port) {
                                Ok(()) => {
                                    self.stream_hosts.insert((node, stream), host);
                                    s.stream_connected(stream);
                                }
                                Err(reason) => s.stream_failed(stream, reason),
                            }
                        }
                        fsp_seller::Action::Write { stream, data } => {
                            s.stream_flushed(stream, 1);
                            if let Some(host) = self.stream_hosts.get(&(node, stream)) {
                                let answer = self.internet.exchange(host, &data);
                                // The simulated host has no buffer of its
                                // own: what the window will not take is
                                // lost. Tests stay inside the window.
                                s.stream_data(stream, &answer);
                            }
                        }
                        fsp_seller::Action::Shutdown { stream } => {
                            self.stream_hosts.remove(&(node, stream));
                        }
                        fsp_seller::Action::Writable { .. } => {}
                        fsp_seller::Action::Describe { request, .. } => {
                            // A made-up description whose fingerprint
                            // names this node, which is all the simulated
                            // link layer needs to find it again.
                            let mut fingerprint = [0u8; 32];
                            fingerprint[..8].copy_from_slice(&(node as u64).to_le_bytes());
                            s.description_ready(
                                request,
                                LinkDescription {
                                    fingerprint,
                                    ufrag: b"simulated".to_vec(),
                                    pwd: b"simulated-password-22b".to_vec(),
                                    candidates: vec![],
                                },
                            );
                        }
                        fsp_seller::Action::CompleteLink { request, remote } => {
                            let mut peer = [0u8; 8];
                            peer.copy_from_slice(&remote.fingerprint[..8]);
                            pending_links.push((node, u64::from_le_bytes(peer) as usize, request));
                        }
                        fsp_seller::Action::CloseLink { link } => closed_links.push(link),
                        // Simulated links form at once, so there is never
                        // one in the making to give up.
                        fsp_seller::Action::AbandonLink { .. } => {}
                        fsp_seller::Action::Winner { ticket, rand } => {
                            self.winners.push((node, *ticket, rand));
                        }
                    }
                }
            }
        }
        for link in closed_links {
            // The seller that asked has already forgotten the link. Only
            // the other end needs to hear.
            if let Some((peer, peer_link)) = self.links[node].remove(&link) {
                self.links[peer].remove(&peer_link);
                match &mut self.nodes[peer] {
                    Node::Seller(s) => s.link_down(peer_link),
                    Node::Customer(c) => c.link_down(peer_link),
                }
            }
        }
        for (opener, other, request) in pending_links {
            if other < self.nodes.len() && other != opener && !self.refuse_links {
                let (link, _) = self.link(opener, other);
                self.seller(opener).service_link_ready(request, link);
            } else {
                self.seller(opener).service_link_failed(request);
            }
        }
        busy
    }

    /// Tells every node the time, in microseconds, and delivers what
    /// that sets going.
    pub fn tick(&mut self, now: u64) {
        for node in &mut self.nodes {
            match node {
                Node::Seller(s) => s.tick(now),
                Node::Customer(c) => c.tick(now),
            }
        }
        self.run();
    }

    /// Delivers cells until every node is idle.
    pub fn run(&mut self) {
        loop {
            let mut busy = false;
            for node in 0..self.nodes.len() {
                busy |= self.drain(node);
            }
            let Some((from, mut flight)) = self.queue.pop_front() else {
                if busy {
                    continue;
                }
                return;
            };
            if let Some(tap) = &mut self.tap
                && let Verdict::Drop = tap(from, flight.to, &mut flight.cell)
            {
                continue;
            }
            self.delivered += 1;
            match &mut self.nodes[flight.to] {
                Node::Seller(s) => s.handle_cell(flight.link, &flight.cell),
                Node::Customer(c) => c.handle_cell(flight.link, &flight.cell),
            }
        }
    }

    /// Removes and returns the events gathered so far for one customer.
    pub fn take_events(&mut self, node: NodeId) -> Vec<Event> {
        let (mine, rest): (Vec<_>, Vec<_>) = self.events.drain(..).partition(|(n, _)| *n == node);
        self.events = rest;
        mine.into_iter().map(|(_, e)| e).collect()
    }
}

/// The keys and descriptor of a simulated seller.
#[derive(Debug, Clone)]
pub struct SellerIdentity {
    /// Continuity secret key.
    pub continuity_secret: [u8; 32],
    /// Medallion secret key.
    pub medallion_secret: [u8; 32],
    /// Medallion public key.
    pub medallion_key: [u8; 32],
    /// Continuity public key.
    pub continuity_key: [u8; 32],
    /// A stand-in Market address.
    pub address: [u8; 32],
    /// The descriptor the seller publishes.
    pub descriptor: ServiceDescriptor,
}

/// Prices and limits for a simulated seller.
#[derive(Debug, Clone, Copy)]
pub struct Terms {
    /// Base units per gibibyte for relaying.
    pub relay_price: u64,
    /// Base units per gibibyte for proxying.
    pub proxy_price: u64,
    /// Cells carried beyond what has been paid for.
    pub credit_limit: u32,
    /// Whether the seller is an open proxy as well as a relay.
    pub proxy: bool,
}

impl Default for Terms {
    fn default() -> Self {
        Self {
            relay_price: 0,
            proxy_price: 0,
            credit_limit: 0,
            proxy: true,
        }
    }
}

/// The payment program address used throughout the simulation.
pub const PROGRAM: [u8; 32] = [0xF5; 32];

impl SellerIdentity {
    /// Makes a seller's keys and descriptor from a label.
    pub fn new(label: &str, terms: Terms) -> Self {
        use fsp_proto::entropy::Entropy;
        use fsp_wire::hash::Sha256;
        let mut e = TestEntropy::new(label.as_bytes());
        let continuity_secret: [u8; 32] = e.array();
        let medallion_secret: [u8; 32] = e.array();
        let recipient: [u8; 32] = e.array();
        let medallion_key = ed25519_public(&medallion_secret);
        let continuity_key = ed25519_public(&continuity_secret);
        let mut descriptor = ServiceDescriptor {
            roles: ROLE_RELAY
                | if terms.proxy {
                    ROLE_PROXY | ROLE_OPEN_PROXY
                } else {
                    0
                },
            continuity_key,
            recipient,
            programs: vec![PROGRAM],
            mint: [0x4D; 32],
            relay_price: terms.relay_price,
            proxy_price: terms.proxy_price,
            face_value_min: 1,
            face_value_max: u64::MAX,
            win_prob_min: 0,
            min_slots_to_decay: 100,
            min_slots_to_expiry: 200,
            min_escrow: 0,
            credit_limit: terms.credit_limit,
            contact: None,
            whitelist: vec![],
            signature: [0; 64],
        };
        let digest = descriptor
            .signing_digest::<Sha2>()
            .expect("descriptor is valid");
        descriptor.signature = sign(&medallion_secret, &digest);
        Self {
            continuity_secret,
            medallion_secret,
            medallion_key,
            continuity_key,
            address: Sha2::hashv(&[b"sim address", &medallion_key]),
            descriptor,
        }
    }

    /// Builds the seller.
    pub fn build(&self, label: &str) -> Seller {
        self.build_with(label, Box::new(AcceptAll))
    }

    /// Builds the seller with a given view of deposits.
    pub fn build_with(&self, label: &str, deposits: Box<dyn DepositView>) -> Seller {
        Seller::new(
            Config {
                continuity_secret: self.continuity_secret,
                medallion_secret: Some(self.medallion_secret),
                descriptor: self.descriptor.clone(),
                open_proxy_ports: vec![],
                burn_rate_max: 2_000,
            },
            Box::new(TestEntropy::new(format!("seller {label}").as_bytes())),
            deposits,
        )
    }
}
