//! A real server and a real client in one process, over UDP on loopback,
//! with a TCP server standing in for a website.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use fsp_testclient::{FetchError, fetch};
use fsp_wire::contact::ContactRecord;
use fsp_wire::message::EndReason;
use fsp_wire::services::{ROLE_DIRECT, ROLE_OPEN_PROXY, ROLE_PROXY, WhitelistEntry};
use peddlerd::server::{Options, Server};
use peddlerd::state::State;

/// A TCP server that reads a request line and answers with `size` bytes
/// of a known pattern, then closes.
fn website(size: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            thread::spawn(move || {
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    match conn.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => return,
                    }
                }
                let _ = conn.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
                let _ = conn.write_all(&body(size));
            });
        }
    });
    addr
}

fn body(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 7 % 253) as u8).collect()
}

struct Running {
    contact: ContactRecord,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    dir: PathBuf,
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

fn server(name: &str, configure: impl FnOnce(&mut Options)) -> Running {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!("fsp-e2e-{name}-{}", u64::from_le_bytes(nonce)));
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

const REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";
const TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn a_page_is_fetched_through_the_server() {
    let site = website(300_000);
    let running = server("fetch", |_| {});
    let fetched = fetch(&running.contact, "localhost", site.port(), REQUEST, TIMEOUT).unwrap();
    assert_eq!(fetched.end, EndReason::Done);
    let expected = [b"HTTP/1.0 200 OK\r\n\r\n".to_vec(), body(300_000)].concat();
    assert_eq!(fetched.response.len(), expected.len());
    assert!(fetched.response == expected);
    let roles = fetched.descriptor.roles;
    assert_eq!(
        roles & (ROLE_PROXY | ROLE_OPEN_PROXY | ROLE_DIRECT),
        ROLE_PROXY | ROLE_OPEN_PROXY | ROLE_DIRECT
    );
    assert_eq!(fetched.descriptor.contact, Some(running.contact));
}

#[test]
fn several_clients_are_served_at_once() {
    let site = website(50_000);
    let running = server("many", |_| {});
    let contact = running.contact;
    let handles: Vec<_> = (0..4)
        .map(|_| {
            thread::spawn(move || {
                fetch(&contact, "localhost", site.port(), REQUEST, TIMEOUT)
                    .unwrap()
                    .response
                    .len()
            })
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), 19 + 50_000);
    }
}

#[test]
fn private_addresses_are_refused_unless_allowed_for_tests() {
    let site = website(10);
    let running = server("private", |o| o.allow_private = false);
    match fetch(&running.contact, "localhost", site.port(), REQUEST, TIMEOUT) {
        Err(FetchError::Refused(EndReason::NotPublic)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_whitelist_is_enforced() {
    let site = website(10);
    let running = server("whitelist", |o| {
        o.open_proxy = false;
        o.whitelist = vec![WhitelistEntry {
            pattern: "localhost".into(),
            ports: vec![site.port()],
        }];
    });
    let ok = fetch(&running.contact, "localhost", site.port(), REQUEST, TIMEOUT).unwrap();
    assert_eq!(ok.response.len(), 19 + 10);
    assert_eq!(ok.descriptor.whitelist.len(), 1);
    // A name that is not listed, and the listed name on another port.
    for (host, port) in [("example.com", site.port()), ("localhost", 9)] {
        match fetch(&running.contact, host, port, REQUEST, TIMEOUT) {
            Err(FetchError::Refused(EndReason::Refused)) => {}
            other => panic!("{host}:{port}: {other:?}"),
        }
    }
}

#[test]
fn a_server_that_is_not_a_proxy_refuses_streams() {
    let site = website(10);
    let running = server("relay-only", |o| {
        o.proxy = false;
        o.open_proxy = false;
    });
    match fetch(&running.contact, "localhost", site.port(), REQUEST, TIMEOUT) {
        Err(FetchError::Refused(EndReason::Refused)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_forged_contact_record_is_refused_before_any_packet_is_sent() {
    let running = server("forged", |_| {});
    let mut forged = running.contact;
    forged.port ^= 1;
    assert!(matches!(
        fetch(&forged, "localhost", 80, REQUEST, TIMEOUT),
        Err(FetchError::BadContactRecord)
    ));
}

#[test]
fn a_connection_that_cannot_be_made_is_reported() {
    // A port with nothing listening.
    let unused = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let running = server("unreachable", |_| {});
    match fetch(&running.contact, "localhost", unused, REQUEST, TIMEOUT) {
        Err(FetchError::Refused(EndReason::Failed)) => {}
        other => panic!("{other:?}"),
    }
}
