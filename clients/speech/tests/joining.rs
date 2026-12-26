//! Servers that make a Market for themselves, in one process over
//! loopback: one founds it, the others join through it, each makes its
//! own Medallions, finds the servers its routing table must list, has
//! them sign, and moves to a new position before the old one expires.
//!
//! The cycle and the life of a position are the whitepaper's, 150 and
//! 4,000 slots, with a handover window of 600. Slots come from a test
//! clock that runs faster than Solana's, and the proof-of-work is the
//! cheap one of the tests.
//!
//! A client then chooses its chain from the Market the servers made,
//! checking their Medallions against the same clock, and fetches through
//! it: once when the Market has formed, and again after every server has
//! moved to a new position.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use fsp_market::{ChainView, TestChain};
use fsp_proto::medallion::Network;
use fsp_proto::ring::forced_connections;
use fsp_wire::contact::ContactRecord;
use peddlerd::server::{MemberOptions, Options, Server};
use peddlerd::state::State;
use speech::client::{Client, Market, State as ClientState};
use speech::socks::Socks;

/// Slots a second on the test clock. At 100, a cycle is 1.5 seconds and
/// a position lasts 40. Six servers in one process then need a machine
/// that can keep up: on a slow one the clock outruns them, lookups go
/// unanswered within their limit, and newcomers miss the two cycles in
/// which they can be admitted. A shared build machine (`CI` is set) gets
/// a clock a quarter as fast. `FSP_TEST_SLOTS_PER_SECOND` sets it outright.
fn slots_per_second() -> u64 {
    std::env::var("FSP_TEST_SLOTS_PER_SECOND")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(if std::env::var_os("CI").is_some() {
            25
        } else {
            100
        })
}

/// A time limit given for the clock at 100 slots a second, stretched to
/// the clock in use.
fn patience(seconds: u64) -> Duration {
    Duration::from_secs(seconds * 100 / slots_per_second().min(100))
}

fn network() -> Network {
    Network {
        pow: fsp_pow::Params::new(48, 5).unwrap(),
        ..Network::provisional()
    }
}

#[derive(Debug, Clone, Default)]
struct Seen {
    address: Option<[u8; 32]>,
    listed: Vec<[u8; 32]>,
    summary: String,
}

struct Running {
    record: ContactRecord,
    proxies: bool,
    seen: Arc<Mutex<Seen>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    dir: PathBuf,
}

impl Running {
    fn seen(&self) -> Seen {
        self.seen.lock().unwrap().clone()
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn server(chain: &Arc<dyn ChainView>, entry: Option<ContactRecord>, proxies: bool) -> Running {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!("speech-join-{}", u64::from_le_bytes(nonce)));
    let state = State::open(&dir).unwrap();
    let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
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
        market: None,
        member: Some(MemberOptions {
            network: network(),
            entry,
            chain: chain.clone(),
        }),
    };
    let mut server = Server::start(&state, &options).unwrap();
    let record = *server.contact();
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (flag, shared) = (stop.clone(), seen.clone());
    let thread = thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            server.step(Duration::from_millis(2)).unwrap();
            *shared.lock().unwrap() = Seen {
                address: server.market_address(),
                listed: server.listed(),
                summary: server.membership().unwrap_or_default(),
            };
        }
    });
    Running {
        record,
        proxies,
        seen,
        stop,
        thread: Some(thread),
        dir,
    }
}

/// Whether every server has a position and lists exactly the servers
/// the addresses now in the Market call for.
fn settled(servers: &[Running]) -> Option<Vec<[u8; 32]>> {
    let seen: Vec<Seen> = servers.iter().map(Running::seen).collect();
    let addresses: Vec<[u8; 32]> = seen.iter().map(|s| s.address).collect::<Option<_>>()?;
    seen.iter()
        .zip(&addresses)
        .all(|(s, own)| s.listed == forced_connections(own, &addresses))
        .then_some(addresses)
}

fn wait_settled(what: &str, servers: &[Running], limit: Duration) -> Vec<[u8; 32]> {
    let start = Instant::now();
    loop {
        if let Some(addresses) = settled(servers) {
            // And still so a moment later: not a table caught in passing.
            thread::sleep(Duration::from_millis(300));
            if settled(servers).as_ref() == Some(&addresses) {
                eprintln!(
                    "{what}: settled after {:.1} s",
                    start.elapsed().as_secs_f32()
                );
                return addresses;
            }
        }
        if start.elapsed() > limit {
            let lines: Vec<String> = servers.iter().map(|s| s.seen().summary).collect();
            panic!("the Market never settled ({what}):\n{}", lines.join("\n"));
        }
        if std::env::var_os("FSP_TRACE").is_some() && start.elapsed().as_millis() % 3000 < 50 {
            for s in servers {
                eprintln!("  {}", s.seen().summary);
            }
            eprintln!();
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn body(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 7 % 253) as u8).collect()
}

/// A site on this machine that answers every connection with `size`
/// bytes.
fn website(size: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            thread::spawn(move || {
                let mut request = [0u8; 4];
                let _ = conn.read(&mut request);
                let _ = conn.write_all(&body(size));
            });
        }
    });
    addr
}

/// Starts a client that enters the Market at `guard`, waits until it
/// has a chain, fetches from the site through it, and returns the Market
/// addresses of the three servers the chain went through.
fn fetch_through(
    what: &str,
    guard: ContactRecord,
    chain: &Arc<dyn ChainView>,
    site: SocketAddr,
    size: usize,
) -> [[u8; 32]; 3] {
    let (socks, events, _) = Socks::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let proxy = socks.address();
    let stop = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new((ClientState::Disconnected, None)));
    let (flag, shared, view) = (stop.clone(), state.clone(), chain.clone());
    let client = thread::spawn(move || {
        let _socks = socks;
        let mut client = Client::new(events);
        let market = Market {
            network: network(),
            chain: view,
        };
        client.connect_market(guard, market).unwrap();
        while !flag.load(Ordering::Relaxed) {
            client.step(Duration::from_millis(2));
            *shared.lock().unwrap() = (client.state().clone(), client.seats());
        }
    });
    let start = Instant::now();
    let seats = loop {
        let (now, seats) = state.lock().unwrap().clone();
        if let (ClientState::Connected, Some(seats)) = (&now, seats) {
            break seats;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "the client never had a chain ({what}): {now:?}"
        );
        thread::sleep(Duration::from_millis(10));
    };
    let built = start.elapsed();

    let mut conn = TcpStream::connect(proxy).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(40)))
        .unwrap();
    conn.write_all(&[5, 1, 0]).unwrap();
    let mut answer = [0u8; 2];
    conn.read_exact(&mut answer).unwrap();
    let host = b"localhost";
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&site.port().to_be_bytes());
    conn.write_all(&request).unwrap();
    let mut reply = [0u8; 10];
    conn.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0, "the proxy refused the connection ({what})");
    conn.write_all(b"GET\n").unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).unwrap();
    assert!(got == body(size), "the fetch came back wrong ({what})");
    eprintln!(
        "{what}: a client built a chain in {:.1} s and fetched {} bytes through it",
        built.as_secs_f32(),
        got.len()
    );

    stop.store(true, Ordering::Relaxed);
    let _ = client.join();
    seats
}

#[test]
fn servers_form_a_market_keep_it_and_regenerate() {
    let network = network();
    let chain: Arc<dyn ChainView> = Arc::new(TestChain::new(
        &network,
        slots_per_second(),
        1_000_000,
        [7; 32],
    ));

    // One server founds the Market, alone.
    let mut servers = vec![server(&chain, None, false)];
    wait_settled("a Market of one", &servers, patience(10));

    // Five more join through it, one after another and then at once.
    let entry = servers[0].record;
    servers.push(server(&chain, Some(entry), true));
    wait_settled("a Market of two", &servers, patience(20));
    servers.push(server(&chain, Some(entry), true));
    wait_settled("a Market of three", &servers, patience(20));
    for _ in 0..3 {
        servers.push(server(&chain, Some(entry), true));
    }
    let first = wait_settled("a Market of six", &servers, patience(40));
    assert_eq!(first.len(), 6);
    assert!(servers.iter().filter(|s| s.proxies).count() == 5);

    // A customer chooses a chain from the Market the servers made.
    let size = 300_000;
    let site = website(size);
    let seats = fetch_through("in the Market of six", entry, &chain, site, size);
    assert_eq!(Some(seats[0]), servers[0].seen().address);
    assert!(seats.iter().all(|a| first.contains(a)));
    assert!(seats[0] != seats[1] && seats[1] != seats[2] && seats[0] != seats[2]);

    // One dies. The rest drop it from their tables.
    let mut dead = servers.remove(3);
    dead.stop();
    let after = wait_settled("after one died", &servers, patience(40));
    assert_eq!(after.len(), 5);

    // Every position expires 4,000 slots after it was founded. Each
    // server must be at a new address by then, with the tables to match.
    let began = chain.slot();
    let start = Instant::now();
    loop {
        if let Some(now) = settled(&servers)
            && now.iter().all(|a| !after.contains(a))
        {
            break;
        }
        assert!(
            chain.slot() < began + network.regeneration_slots + 1_500,
            "not every server regenerated:\n{}",
            servers
                .iter()
                .map(|s| s.seen().summary)
                .collect::<Vec<_>>()
                .join("\n")
        );
        thread::sleep(Duration::from_millis(100));
    }
    eprintln!(
        "every server regenerated within {:.0} s",
        start.elapsed().as_secs_f32()
    );
    let last = wait_settled("after regeneration", &servers, patience(40));

    // A customer who comes now is served from the new positions.
    let seats = fetch_through("after regeneration", entry, &chain, site, size);
    assert!(seats.iter().all(|a| last.contains(a)));
    assert!(seats.iter().all(|a| !first.contains(a)));
}

/// The same joining, by the clock of a Solana validator on this machine:
/// the slot is the validator's, and every Medallion is bound to the hash
/// of the first finalized block of its cycle, which each server and the
/// client fetch for themselves.
#[test]
fn servers_join_by_the_slots_and_block_hashes_of_a_validator() {
    let Some(validator) = fsp_chain::local::Validator::start_fast() else {
        return;
    };
    let network = network();
    let view = || -> Arc<dyn ChainView> {
        Arc::new(fsp_chain::cycles::Cycles::start(
            &validator.url,
            network.cycle_slots,
            4,
        ))
    };

    // Each server follows the validator for itself, as each would its
    // own node.
    let mut servers = vec![server(&view(), None, false)];
    wait_settled(
        "a Market of one, on a validator",
        &servers,
        Duration::from_secs(60),
    );
    let entry = servers[0].record;
    for _ in 0..3 {
        servers.push(server(&view(), Some(entry), true));
    }
    let seated = wait_settled(
        "a Market of four, on a validator",
        &servers,
        Duration::from_secs(180),
    );
    assert_eq!(seated.len(), 4);

    // So does the client, which must come to the same hashes to accept
    // the servers' Medallions.
    let size = 300_000;
    let site = website(size);
    let clock = view();
    let seats = fetch_through("on a validator", entry, &clock, site, size);
    assert!(seats.iter().all(|a| seated.contains(a)));

    // Four cycles on, every server has made a Medallion for each cycle
    // as its block became final, and taken in the others'. Nobody has
    // been dropped for a stale one, and a new customer is served.
    let began = clock.slot();
    while clock.slot() < began + 4 * network.cycle_slots {
        thread::sleep(Duration::from_millis(200));
    }
    let later = wait_settled(
        "four cycles later, on a validator",
        &servers,
        Duration::from_secs(60),
    );
    assert_eq!(later, seated, "the servers kept their positions");
    fetch_through("four cycles later", entry, &clock, site, size);
}
