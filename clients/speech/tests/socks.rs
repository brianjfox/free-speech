//! The client, a real server, and a TCP server standing in for a website,
//! in one process over loopback. A program's part is played by plain
//! SOCKS5 written out by hand.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fsp_wire::contact::ContactRecord;
use peddlerd::server::{Options, Server};
use peddlerd::state::State;
use speech::client::{Client, State as ClientState};
use speech::socks::Socks;

fn body(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 7 % 253) as u8).collect()
}

/// Answers a request line with `size` bytes of a known pattern, or, asked
/// to `ECHO`, sends back everything it reads until the far side stops.
fn website(size: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            thread::spawn(move || {
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                while !line.ends_with(b"\n") {
                    match conn.read(&mut byte) {
                        Ok(1) => line.push(byte[0]),
                        _ => return,
                    }
                }
                if line.starts_with(b"ECHO") {
                    let mut buffer = [0u8; 4096];
                    while let Ok(n) = conn.read(&mut buffer) {
                        if n == 0 || conn.write_all(&buffer[..n]).is_err() {
                            return;
                        }
                    }
                } else {
                    let _ = conn.write_all(&body(size));
                }
            });
        }
    });
    addr
}

struct Running {
    contact: ContactRecord,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    dir: PathBuf,
}

impl Running {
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

fn server(name: &str, configure: impl FnOnce(&mut Options)) -> Running {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!("speech-{name}-{}", u64::from_le_bytes(nonce)));
    let state = State::open(&dir).unwrap();
    let mut options = Options {
        listen: "127.0.0.1:0".parse().unwrap(),
        bind: None,
        proxy: true,
        open_proxy: true,
        whitelist: vec![],
        open_proxy_ports: vec![],
        allow_private: true,
        slot: 42,
        payments: None,
        peers: vec![],
        market: None,
        member: None,
    };
    configure(&mut options);
    let mut server = Server::start(&state, &options).unwrap();
    let contact = *server.contact();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            server.step(Duration::from_millis(5)).unwrap();
        }
    });
    Running {
        contact,
        stop,
        thread: Some(thread),
        dir,
    }
}

/// A client running on its own thread.
struct Proxy {
    socks: SocketAddr,
    stop: Arc<AtomicBool>,
    state: Arc<std::sync::Mutex<ClientState>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Proxy {
    fn start(contact: Option<ContactRecord>) -> Self {
        Self::start_chain(contact.into_iter().collect())
    }

    fn start_chain(chain: Vec<ContactRecord>) -> Self {
        let (socks, events, _) = Socks::listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socks.address();
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(std::sync::Mutex::new(ClientState::Disconnected));
        let (flag, shared) = (stop.clone(), state.clone());
        let thread = thread::spawn(move || {
            let _socks = socks;
            let mut client = Client::new(events);
            if !chain.is_empty() {
                client.connect_chain(chain).unwrap();
            }
            while !flag.load(Ordering::Relaxed) {
                client.step(Duration::from_millis(5));
                *shared.lock().unwrap() = client.state().clone();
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
        self.state.lock().unwrap().clone()
    }

    fn wait_for(&self, what: &str, wanted: impl Fn(&ClientState) -> bool) {
        let start = Instant::now();
        while !wanted(&self.state()) {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "never {what}: {:?}",
                self.state()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_connected(&self) {
        self.wait_for("connected", |s| *s == ClientState::Connected);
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

/// Asks the proxy for a connection the way a program would, and returns
/// the connection and the proxy's reply code.
fn socks_request(proxy: SocketAddr, command: u8, address: &[u8], port: u16) -> (TcpStream, u8) {
    let mut conn = TcpStream::connect(proxy).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(40)))
        .unwrap();
    conn.write_all(&[5, 1, 0]).unwrap();
    let mut answer = [0u8; 2];
    conn.read_exact(&mut answer).unwrap();
    assert_eq!(answer, [5, 0]);
    let mut request = vec![5, command, 0];
    request.extend_from_slice(address);
    request.extend_from_slice(&port.to_be_bytes());
    conn.write_all(&request).unwrap();
    let mut reply = [0u8; 10];
    conn.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 5);
    (conn, reply[1])
}

fn named(host: &str) -> Vec<u8> {
    let mut address = vec![3, host.len() as u8];
    address.extend_from_slice(host.as_bytes());
    address
}

fn connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, u8) {
    socks_request(proxy, 1, &named(host), port)
}

#[test]
fn a_program_fetches_through_the_proxy() {
    let size = 3_000_000;
    let site = website(size);
    let server = server("fetch", |_| {});
    let proxy = Proxy::start(Some(server.contact));
    proxy.wait_connected();

    let (mut conn, code) = connect(proxy.socks, "localhost", site.port());
    assert_eq!(code, 0);
    conn.write_all(b"GET\n").unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).unwrap();
    assert_eq!(got.len(), size);
    assert!(got == body(size));
}

#[test]
fn data_goes_both_ways_and_many_at_once() {
    let site = website(0);
    let server = server("echo", |_| {});
    let proxy = Proxy::start(Some(server.contact));
    proxy.wait_connected();

    let workers: Vec<_> = (0..8usize)
        .map(|n| {
            let (socks, port) = (proxy.socks, site.port());
            thread::spawn(move || {
                // The host name is in capitals to show that the proxy
                // puts it in the form the protocol requires.
                let (mut conn, code) = connect(socks, "LOCALHOST", port);
                assert_eq!(code, 0);
                conn.write_all(b"ECHO\n").unwrap();
                let sent: Vec<u8> = (0..400_000).map(|i| ((i + n) * 31 % 251) as u8).collect();
                let mut writer = conn.try_clone().unwrap();
                let copy = sent.clone();
                let writing = thread::spawn(move || writer.write_all(&copy).unwrap());
                let mut got = vec![0u8; sent.len()];
                conn.read_exact(&mut got).unwrap();
                writing.join().unwrap();
                assert!(got == sent);
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}

#[test]
fn refusals_reach_the_program_as_socks_replies() {
    let server = server("refuse", |_| {});
    let proxy = Proxy::start(Some(server.contact));
    proxy.wait_connected();

    // A port nothing listens on: connection refused.
    let unused = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert_eq!(connect(proxy.socks, "localhost", unused).1, 0x05);
    // An IPv4 address: this proxy takes names only.
    assert_eq!(
        socks_request(proxy.socks, 1, &[1, 127, 0, 0, 1], 80).1,
        0x08
    );
    // An IP address written as a name is not a host name either.
    assert_ne!(connect(proxy.socks, "127.0.0.1", 80).1, 0);
    // BIND and UDP ASSOCIATE are not offered.
    assert_eq!(
        socks_request(proxy.socks, 2, &named("localhost"), 80).1,
        0x07
    );
    assert_eq!(
        socks_request(proxy.socks, 3, &named("localhost"), 80).1,
        0x07
    );
}

#[test]
fn a_server_that_keeps_customers_off_its_own_network_says_so() {
    let site = website(10);
    let server = server("private", |o| o.allow_private = false);
    let proxy = Proxy::start(Some(server.contact));
    proxy.wait_connected();
    assert_eq!(connect(proxy.socks, "localhost", site.port()).1, 0x02);
}

#[test]
fn with_no_server_every_request_is_refused() {
    let proxy = Proxy::start(None);
    assert_eq!(connect(proxy.socks, "localhost", 80).1, 0x03);
    assert_eq!(proxy.state(), ClientState::Disconnected);
}

#[test]
fn a_forged_contact_record_is_refused() {
    let server = server("forged", |_| {});
    let mut contact = server.contact;
    contact.port ^= 1;
    let (_socks, events, _) = Socks::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    assert!(Client::new(events).connect(contact).is_err());
}

#[test]
fn the_proxy_refuses_to_listen_beyond_this_machine() {
    assert!(Socks::listen("0.0.0.0:0".parse().unwrap()).is_err());
}

#[test]
fn a_lost_server_ends_connections_and_the_client_says_it_is_waiting() {
    let site = website(0);
    let mut server = server("lost", |_| {});
    let proxy = Proxy::start(Some(server.contact));
    proxy.wait_connected();

    let (mut conn, code) = connect(proxy.socks, "localhost", site.port());
    assert_eq!(code, 0);
    conn.write_all(b"ECHO\nhello").unwrap();
    let mut got = [0u8; 5];
    conn.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello");

    server.stop();
    proxy.wait_for("waiting", |s| matches!(s, ClientState::Waiting(_)));
    // The program's connection ends rather than hanging.
    let mut rest = Vec::new();
    let _ = conn.read_to_end(&mut rest);
    // And new requests are refused at once.
    assert_eq!(connect(proxy.socks, "localhost", site.port()).1, 0x03);
}

#[test]
fn an_idle_client_stays_connected() {
    // Longer than the silence the client tolerates: the server's answers
    // to the client's probes are what keep it from giving up.
    let site = website(100);
    let server = server("idle", |_| {});
    let proxy = Proxy::start(Some(server.contact));
    proxy.wait_connected();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(13) {
        assert_eq!(proxy.state(), ClientState::Connected);
        thread::sleep(Duration::from_millis(50));
    }
    let (mut conn, code) = connect(proxy.socks, "localhost", site.port());
    assert_eq!(code, 0);
    conn.write_all(b"GET\n").unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).unwrap();
    assert!(got == body(100));
}

#[test]
fn a_program_fetches_through_a_chain_of_three_servers() {
    let size = 3_000_000;
    let site = website(size);
    // Only the last may connect anywhere. The others pass cells on, each
    // over a link it keeps to the next.
    let proxy = server("chain-proxy", |_| {});
    let relay = server("chain-relay", |o| {
        o.proxy = false;
        o.open_proxy = false;
        o.peers = vec![proxy.contact];
    });
    let guard = server("chain-guard", |o| {
        o.proxy = false;
        o.open_proxy = false;
        o.peers = vec![relay.contact];
    });
    let client = Proxy::start_chain(vec![guard.contact, relay.contact, proxy.contact]);
    client.wait_connected();

    let (mut conn, code) = connect(client.socks, "localhost", site.port());
    assert_eq!(code, 0);
    conn.write_all(b"GET\n").unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).unwrap();
    assert_eq!(got.len(), size);
    assert!(got == body(size));
}

#[test]
fn a_chain_whose_servers_are_not_linked_fails_cleanly() {
    let proxy = server("unlinked-proxy", |_| {});
    // The guard keeps no link to the proxy.
    let guard = server("unlinked-guard", |_| {});
    let client = Proxy::start_chain(vec![guard.contact, proxy.contact]);
    client.wait_for(
        "told the chain is broken",
        |s| matches!(s, ClientState::Waiting(why) if why.contains("could not reach the next")),
    );
}

#[test]
fn a_chain_that_ends_at_a_server_that_does_not_proxy_is_refused() {
    let relay = server("noproxy-relay", |o| {
        o.proxy = false;
        o.open_proxy = false;
    });
    let guard = server("noproxy-guard", |o| o.peers = vec![relay.contact]);
    let client = Proxy::start_chain(vec![guard.contact, relay.contact]);
    client.wait_for("refused", |s| {
        *s == ClientState::Unusable("the server does not proxy".into())
    });
}
