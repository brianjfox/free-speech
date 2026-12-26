//! A client that chooses its chain from a test Market of real servers,
//! in one process over loopback.
//!
//! The Market is made all at once by the test (`peddlerd::market::make`),
//! not joined. Everything after that is as it would be between machines:
//! the servers keep links to the neighbors their routing tables list,
//! the client navigates from its guard to two random points, checking
//! every Medallion and table, has the three servers link up over WebRTC
//! from descriptions it carries between them, and fetches through them.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use fsp_control::TestMarket;
use fsp_proto::medallion::TestHash;
use fsp_wire::contact::ContactRecord;
use peddlerd::market::{Member, Place, make, network, new_description};
use peddlerd::server::{Options, Server, contact_record};
use peddlerd::state::State;
use speech::client::{Client, Market, State as ClientState};
use speech::socks::Socks;

fn body(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 7 % 253) as u8).collect()
}

fn website(size: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            thread::spawn(move || {
                let mut line = [0u8; 4];
                if conn.read_exact(&mut line).is_ok() {
                    let _ = conn.write_all(&body(size));
                }
            });
        }
    });
    addr
}

/// What a running server last reported about itself.
#[derive(Debug, Clone, Copy, Default)]
struct Seen {
    service_links: usize,
    routes: usize,
    neighbors: (usize, usize),
    cells: u64,
    connections: usize,
}

struct Running {
    record: ContactRecord,
    address: [u8; 32],
    proxies: bool,
    seen: Arc<Mutex<Seen>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    dir: PathBuf,
}

impl Running {
    fn seen(&self) -> Seen {
        *self.seen.lock().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts a test Market of `count` servers, of which the first
/// `relays_only` do not proxy.
fn market(count: usize, relays_only: usize) -> (TestMarket, Vec<Running>) {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    let root = std::env::temp_dir().join(format!("speech-market-{}", u64::from_le_bytes(nonce)));
    // A place names its neighbors' addresses, so every port must be
    // known before any server starts.
    let sockets: Vec<UdpSocket> = (0..count)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    drop(sockets);
    let states: Vec<State> = (0..count)
        .map(|i| State::open(&root.join(i.to_string())).unwrap())
        .collect();
    let members: Vec<Member> = states
        .iter()
        .zip(&addresses)
        .map(|(state, address)| Member {
            continuity_secret: state.continuity_secret,
            record: contact_record(state, *address, 0),
        })
        .collect();
    let description = new_description().unwrap();
    let places: Vec<Place> = make(&description, &members).unwrap();

    let running = states
        .into_iter()
        .zip(places)
        .zip(addresses)
        .enumerate()
        .map(|(i, ((state, place), listen))| {
            let proxies = i >= relays_only;
            let address = place.address();
            let options = Options {
                listen,
                bind: None,
                proxy: proxies,
                open_proxy: proxies,
                whitelist: vec![],
                open_proxy_ports: vec![],
                allow_private: true,
                slot: 0,
                payments: None,
                peers: vec![],
                market: Some(place),
                member: None,
            };
            let mut server = Server::start(&state, &options).unwrap();
            let record = *server.contact();
            let stop = Arc::new(AtomicBool::new(false));
            let seen = Arc::new(Mutex::new(Seen::default()));
            let (flag, shared) = (stop.clone(), seen.clone());
            let thread = thread::spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    server.step(Duration::from_millis(2)).unwrap();
                    let mut seen = shared.lock().unwrap();
                    seen.service_links = server.service_links();
                    seen.routes = server.route_count();
                    seen.neighbors = server.peers();
                    seen.cells = server.cells().0 + server.cells().1;
                    seen.connections = seen.connections.max(server.connection_count());
                }
            });
            Running {
                record,
                address,
                proxies,
                seen,
                stop,
                thread: Some(thread),
                dir: root.join(i.to_string()),
            }
        })
        .collect();
    (description, running)
}

fn wait(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "never: {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Every server has a link to every neighbor its table lists.
fn wait_linked(servers: &[Running]) {
    wait(
        "the Market's own links came up",
        Duration::from_secs(30),
        || {
            servers.iter().all(|s| {
                let (listed, up) = s.seen().neighbors;
                listed > 0 && up == listed
            })
        },
    );
}

/// The client's state, and the Market addresses of its chain.
type Standing = (ClientState, Option<[[u8; 32]; 3]>);

struct Proxy {
    socks: SocketAddr,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<Standing>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Proxy {
    fn start(guard: ContactRecord, description: TestMarket) -> Self {
        let (socks, events, _) = Socks::listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socks.address();
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new((ClientState::Disconnected, None)));
        let (flag, shared) = (stop.clone(), state.clone());
        let thread = thread::spawn(move || {
            let _socks = socks;
            let mut client = Client::new(events);
            let market = Market {
                network: network(&description).unwrap(),
                chain: Arc::new(TestHash(description.block_hash)),
            };
            client.connect_market(guard, market).unwrap();
            while !flag.load(Ordering::Relaxed) {
                client.step(Duration::from_millis(2));
                *shared.lock().unwrap() = (client.state().clone(), client.seats());
            }
        });
        Self {
            socks: address,
            stop,
            state,
            thread: Some(thread),
        }
    }

    fn state(&self) -> ClientState {
        self.state.lock().unwrap().0.clone()
    }

    fn connected(&self) -> [[u8; 32]; 3] {
        let start = Instant::now();
        loop {
            let (state, seats) = self.state.lock().unwrap().clone();
            if let (ClientState::Connected, Some(seats)) = (&state, seats) {
                return seats;
            }
            assert!(
                start.elapsed() < Duration::from_secs(40),
                "never connected: {state:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn fetch(proxy: SocketAddr, port: u16) -> Vec<u8> {
    let mut conn = TcpStream::connect(proxy).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(40)))
        .unwrap();
    conn.write_all(&[5, 1, 0]).unwrap();
    let mut answer = [0u8; 2];
    conn.read_exact(&mut answer).unwrap();
    let host = b"localhost";
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&port.to_be_bytes());
    conn.write_all(&request).unwrap();
    let mut reply = [0u8; 10];
    conn.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0, "the proxy refused the connection");
    conn.write_all(b"GET\n").unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).unwrap();
    got
}

#[test]
fn a_client_chooses_its_chain_from_the_market_and_fetches_through_it() {
    let size = 3_000_000;
    let site = website(size);
    let (description, servers) = market(7, 2);
    wait_linked(&servers);
    let by_address = |a: &[u8; 32]| servers.iter().position(|s| s.address == *a).unwrap();

    // Several customers, one after another, all entering at the same
    // guard. Each builds a chain of its own.
    let guard = &servers[0];
    let mut chains = HashSet::new();
    // How often a seller is chosen depends on how much of the ring falls
    // to it, which in a Market of seven is very uneven. So the test asks
    // only that not every customer gets the same chain.
    for round in 0..16 {
        if round >= 4 && chains.len() >= 2 {
            break;
        }
        let before: Vec<u64> = servers.iter().map(|s| s.seen().cells).collect();
        let proxy = Proxy::start(guard.record, description);
        let seats = proxy.connected();
        let [g, r, p] = seats.map(|a| by_address(&a));
        assert_eq!(g, 0, "the chain begins at the server named");
        assert!(g != r && r != p && g != p, "three different servers");
        assert!(servers[p].proxies, "the last server is one that proxies");

        if round == 0 {
            let got = fetch(proxy.socks, site.port());
            assert_eq!(got.len(), size);
            assert!(got == body(size));
            // The data went through the three chosen and no others.
            thread::sleep(Duration::from_millis(100));
            for (i, server) in servers.iter().enumerate() {
                let carried = server.seen().cells - before[i];
                if [g, r, p].contains(&i) {
                    assert!(carried > 2_900, "server {i} carried {carried} cells");
                } else {
                    assert!(
                        carried < 200,
                        "server {i}, not on the chain, carried {carried}"
                    );
                }
            }
            // The guard made a link to the relay and the relay to the
            // proxy, for this customer.
            assert!(servers[g].seen().service_links >= 1);
            assert!(servers[r].seen().service_links >= 1);
        }
        chains.insert((r, p));
        drop(proxy);
    }
    assert!(
        chains.len() >= 2,
        "every customer was given the same chain: {chains:?}"
    );

    // With the customers gone, the links made for them are closed, and
    // the Market's own links remain.
    wait(
        "links made for customers closed",
        Duration::from_secs(40),
        || {
            servers
                .iter()
                .all(|s| s.seen().service_links == 0 && s.seen().routes == 0)
        },
    );
    for server in &servers {
        let (listed, up) = server.seen().neighbors;
        assert_eq!(listed, up);
    }
}

#[test]
fn a_market_whose_medallions_do_not_check_is_refused() {
    let (mut description, servers) = market(4, 0);
    wait_linked(&servers);
    // The customer was told of another Market: the block hash these
    // servers' Medallions are bound to is not the one it expects.
    description.block_hash[0] ^= 1;
    let proxy = Proxy::start(servers[0].record, description);
    wait(
        "the client gave up",
        Duration::from_secs(20),
        || matches!(proxy.state(), ClientState::Waiting(why) if why.contains("no chain could be built")),
    );
}
