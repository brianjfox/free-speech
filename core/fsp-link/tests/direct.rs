//! WebRTC library trial (work package 0.2): direct connection from the
//! fields of a contact record, over real UDP sockets on the loopback
//! interface. Each test runs the Peddler's end on its own thread.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fsp_link::credentials;
use fsp_link::direct::{Certificate, Dialer, LinkError, LinkEvent, LinkId, Listener, random_knock};
use str0m::ice::{StunMessage, TransId};

/// Size of a cell (Appendix G.3).
const CELL: usize = 1024;
/// Cells sent in each direction by the bulk test.
const CELLS: u32 = 4000;
/// Upper bound on any one test.
const DEADLINE: Duration = Duration::from_secs(60);

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// A cell whose every byte depends on its sequence number and direction.
fn cell(seq: u32, direction: u8) -> Vec<u8> {
    let mut out = vec![0u8; CELL];
    out[..4].copy_from_slice(&seq.to_le_bytes());
    out[4] = direction;
    for (i, byte) in out.iter_mut().enumerate().skip(5) {
        *byte = (seq.wrapping_mul(31).wrapping_add(i as u32) % 251) as u8;
    }
    out
}

/// What a client needs from a contact record.
#[derive(Clone, Copy)]
struct Contact {
    addr: SocketAddr,
    fingerprint: [u8; 32],
    knock: [u8; 16],
}

/// A Peddler end running on a thread.
struct Server {
    contact: Contact,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<Listener>,
}

impl Server {
    /// Starts a listener and runs `on_step` after every step until stopped.
    fn start(
        addr: SocketAddr,
        certificate: Certificate,
        knock: [u8; 16],
        mut on_step: impl FnMut(&mut Listener, Vec<LinkEvent>) + Send + 'static,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (tx, rx) = mpsc::channel();
        let thread = thread::spawn(move || {
            let mut listener = Listener::bind(addr, certificate, knock).unwrap();
            tx.send(Contact {
                addr: listener.local_addr(),
                fingerprint: listener.fingerprint(),
                knock: listener.knock(),
            })
            .unwrap();
            while !flag.load(Ordering::Relaxed) {
                let events = listener.step(Duration::from_millis(5)).unwrap();
                on_step(&mut listener, events);
            }
            listener
        });
        let contact = rx.recv().unwrap();
        Self {
            contact,
            stop,
            thread,
        }
    }

    /// A listener with a new certificate and knock that ignores its events.
    fn idle() -> Self {
        Self::start(
            loopback(),
            Certificate::generate().unwrap(),
            random_knock().unwrap(),
            |_, _| {},
        )
    }

    fn stop(self) -> Listener {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.join().unwrap()
    }
}

/// Steps `dialer` until its channel opens.
fn wait_open(dialer: &mut Dialer) -> Result<(), LinkError> {
    let start = Instant::now();
    while !dialer.is_open() {
        assert!(start.elapsed() < DEADLINE, "the link did not open");
        dialer.step(Duration::from_millis(5))?;
    }
    Ok(())
}

/// Requirements (a), (b), (c), and the server half of (e): the client holds
/// only address, fingerprint, and knock; 4,000 cells of 1,024 bytes go each
/// way on the one channel and arrive whole and in order; the server accepts
/// a client certificate it has never seen.
#[test]
fn cells_flow_both_ways_in_order() {
    let (seen_tx, seen_rx) = mpsc::channel();
    let mut link: Option<LinkId> = None;
    let mut sent = 0u32;
    let mut received = 0u32;
    let server = Server::start(
        loopback(),
        Certificate::generate().unwrap(),
        random_knock().unwrap(),
        move |listener, events| {
            for event in events {
                match event {
                    LinkEvent::Opened(id) => {
                        link = Some(id);
                        let fingerprint = listener.peer_fingerprint(id).unwrap();
                        seen_tx.send(fingerprint).unwrap();
                    }
                    LinkEvent::Message(_, data) => {
                        assert_eq!(data, cell(received, b'c'), "cell {received} from client");
                        received += 1;
                    }
                    LinkEvent::Closed(_) => link = None,
                }
            }
            if let Some(id) = link {
                while sent < CELLS && listener.send(id, &cell(sent, b's')).unwrap() {
                    sent += 1;
                }
            }
        },
    );

    let contact = server.contact;
    let mut dialer = Dialer::connect(contact.addr, contact.fingerprint, contact.knock).unwrap();
    wait_open(&mut dialer).unwrap();
    let opened = Instant::now();

    let mut sent = 0u32;
    let mut received = 0u32;
    // Until everything has gone each way. Receiving can finish first:
    // sending waits whenever the link's buffer is full.
    while received < CELLS || sent < CELLS {
        assert!(
            opened.elapsed() < DEADLINE,
            "stalled at {received} cells received, {sent} sent"
        );
        while sent < CELLS && dialer.send(&cell(sent, b'c')).unwrap() {
            sent += 1;
        }
        for event in dialer.step(Duration::from_millis(5)).unwrap() {
            match event {
                LinkEvent::Message(_, data) => {
                    assert_eq!(data, cell(received, b's'), "cell {received} from server");
                    received += 1;
                }
                LinkEvent::Closed(_) => panic!("the link closed early"),
                LinkEvent::Opened(_) => {}
            }
        }
    }
    assert_eq!(sent, CELLS);
    let elapsed = opened.elapsed();
    // Keep stepping so the server receives the tail of what was sent.
    let drain = Instant::now();
    while drain.elapsed() < Duration::from_millis(500) {
        dialer.step(Duration::from_millis(5)).unwrap();
    }

    let megabits = f64::from(CELLS) * CELL as f64 * 8.0 / elapsed.as_secs_f64() / 1e6;
    println!(
        "{CELLS} cells each way in {elapsed:?}: {megabits:.1} Mbit/s per direction (debug or \
         release build as run, loopback, both directions at once)"
    );

    // The server saw this client's certificate and accepted it unseen.
    let seen = seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(seen, Some(dialer.local_fingerprint()));

    let listener = server.stop();
    assert_eq!(listener.link_count(), 1);
}

/// Requirement (b), many clients: two clients with different user name
/// fragments use the one port at the same time, and each gets its own cells
/// echoed back.
#[test]
fn two_clients_share_one_port() {
    let server = Server::start(
        loopback(),
        Certificate::generate().unwrap(),
        random_knock().unwrap(),
        |listener, events| {
            for event in events {
                if let LinkEvent::Message(id, data) = event {
                    // An echo may be refused when the buffer is full. The
                    // test sends little enough that it never is.
                    assert!(listener.send(id, &data).unwrap());
                }
            }
        },
    );
    let contact = server.contact;
    let mut a = Dialer::connect(contact.addr, contact.fingerprint, contact.knock).unwrap();
    let mut b = Dialer::connect(contact.addr, contact.fingerprint, contact.knock).unwrap();
    assert_ne!(a.ufrag(), b.ufrag());

    let start = Instant::now();
    while !(a.is_open() && b.is_open()) {
        assert!(start.elapsed() < DEADLINE, "the links did not open");
        a.step(Duration::from_millis(2)).unwrap();
        b.step(Duration::from_millis(2)).unwrap();
    }

    const EACH: u32 = 50;
    for seq in 0..EACH {
        assert!(a.send(&cell(seq, b'a')).unwrap());
        assert!(b.send(&cell(seq, b'b')).unwrap());
    }
    let (mut got_a, mut got_b) = (0u32, 0u32);
    while got_a < EACH || got_b < EACH {
        assert!(start.elapsed() < DEADLINE, "echoes stalled");
        for event in a.step(Duration::from_millis(2)).unwrap() {
            if let LinkEvent::Message(_, data) = event {
                assert_eq!(data, cell(got_a, b'a'));
                got_a += 1;
            }
        }
        for event in b.step(Duration::from_millis(2)).unwrap() {
            if let LinkEvent::Message(_, data) = event {
                assert_eq!(data, cell(got_b, b'b'));
                got_b += 1;
            }
        }
    }
    assert_eq!(server.stop().link_count(), 2);
}

/// Builds a binding request as a connectivity check would send it.
fn binding_request(username: &str, password: Option<&str>) -> Vec<u8> {
    let provider = str0m::crypto::from_feature_flags();
    let message =
        StunMessage::binding_request(username, TransId::new(), true, 7, 1_845_501_695, false);
    let mut buf = vec![0u8; 512];
    let len = message
        .to_bytes(password.map(str::as_bytes), &mut buf, |key, parts| {
            provider.sha1_hmac_provider.sha1_hmac(key, parts)
        })
        .unwrap();
    buf.truncate(len);
    buf
}

/// Sends `datagram` to `to` from `socket` and returns whatever comes back
/// within `wait`.
fn probe(socket: &UdpSocket, to: SocketAddr, datagram: &[u8], wait: Duration) -> Option<Vec<u8>> {
    socket.send_to(datagram, to).unwrap();
    socket.set_read_timeout(Some(wait)).unwrap();
    let mut buf = [0u8; 2000];
    match socket.recv_from(&mut buf) {
        Ok((len, _)) => Some(buf[..len].to_vec()),
        Err(_) => None,
    }
}

/// Requirement (d): a request with wrong credentials, and anything else a
/// stranger might send, gets no reply at all. A control request with the
/// right credentials, sent the same way, does get a reply, so the silence is
/// not an accident of how the probes are built.
#[test]
fn wrong_credentials_get_silence() {
    let server = Server::idle();
    let contact = server.contact;
    let peddler = credentials::peddler(&contact.knock);
    let wrong = credentials::peddler(&[0x55; 16]);
    let client = "0123456789abcdef";
    let silence = Duration::from_millis(400);

    let good_name = format!("{}:{client}", peddler.ufrag);
    // A request ends with the 20-byte integrity code and then the 8-byte
    // checksum attribute. Damage one bit of the integrity code.
    let mut damaged = binding_request(&good_name, Some(&peddler.pwd));
    let in_code = damaged.len() - 8 - 1;
    damaged[in_code] ^= 1;
    let mut dtls_like = vec![22u8, 0xfe, 0xfd];
    dtls_like.extend_from_slice(&[0u8; 60]);

    let probes: Vec<(&str, Vec<u8>)> = vec![
        (
            "right user name, wrong password",
            binding_request(&good_name, Some(&wrong.pwd)),
        ),
        (
            "wrong Peddler fragment, right password",
            binding_request(&format!("{}:{client}", wrong.ufrag), Some(&peddler.pwd)),
        ),
        (
            "credentials of another knock",
            binding_request(&format!("{}:{client}", wrong.ufrag), Some(&wrong.pwd)),
        ),
        (
            "client fragment not 16 lowercase hex characters",
            binding_request(
                &format!("{}:0123456789ABCDEF", peddler.ufrag),
                Some(&peddler.pwd),
            ),
        ),
        ("no integrity code", binding_request(&good_name, None)),
        ("integrity code damaged by one bit", damaged),
        ("DTLS-like datagram", dtls_like),
        ("zero bytes", vec![0u8; 100]),
        ("one byte", vec![1u8]),
    ];
    for (what, datagram) in &probes {
        let socket = UdpSocket::bind(loopback()).unwrap();
        let reply = probe(&socket, contact.addr, datagram, silence);
        assert!(reply.is_none(), "{what}: got a reply of {:?}", reply);
    }

    // Control: the right credentials get a binding success response.
    let socket = UdpSocket::bind(loopback()).unwrap();
    let good = binding_request(&good_name, Some(&peddler.pwd));
    let reply = probe(&socket, contact.addr, &good, Duration::from_secs(5))
        .expect("a request with the right credentials is answered");
    assert_eq!(&reply[..2], &[0x01, 0x01], "binding success response");

    // The same address is now known to the server. A bad request from it is
    // still met with silence.
    let bad = binding_request(&good_name, Some(&wrong.pwd));
    let reply = probe(&socket, contact.addr, &bad, silence);
    assert!(reply.is_none(), "known address, wrong password: {reply:?}");

    // Only the control request made a link.
    assert_eq!(server.stop().link_count(), 1);
}

/// Requirement (d) seen from a whole client: the right address and
/// fingerprint with the wrong knock never opens a link.
#[test]
fn wrong_knock_never_connects() {
    let server = Server::idle();
    let contact = server.contact;
    let mut knock = contact.knock;
    knock[0] ^= 1;
    let mut dialer = Dialer::connect(contact.addr, contact.fingerprint, knock).unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        // An error is acceptable here. An open link is not.
        if dialer.step(Duration::from_millis(5)).is_err() {
            break;
        }
        assert!(!dialer.is_open());
    }
    assert_eq!(server.stop().link_count(), 0);
}

/// The client half of requirement (e): a Peddler whose certificate does not
/// match the fingerprint in the contact record is refused, although the
/// knock is right.
#[test]
fn wrong_fingerprint_is_refused() {
    let server = Server::idle();
    let contact = server.contact;
    let mut fingerprint = contact.fingerprint;
    fingerprint[31] ^= 1;
    let mut dialer = Dialer::connect(contact.addr, fingerprint, contact.knock).unwrap();

    let start = Instant::now();
    let error = loop {
        assert!(start.elapsed() < DEADLINE, "no error and no link");
        match dialer.step(Duration::from_millis(5)) {
            Ok(events) => {
                assert!(!events.iter().any(|e| matches!(e, LinkEvent::Opened(_))));
                assert!(!dialer.is_open());
            }
            Err(e) => break e,
        }
    };
    let text = error.to_string();
    assert!(text.contains("fingerprint"), "unexpected error: {text}");
    server.stop();
}

/// Requirement (a), a fixed certificate: the certificate is two byte
/// strings. A listener rebuilt from them on the same port has the same
/// fingerprint, and a client holding the old contact data connects to it.
#[test]
fn certificate_survives_a_restart() {
    let certificate = Certificate::generate().unwrap();
    let saved = (
        certificate.certificate_der().to_vec(),
        certificate.private_key_der().to_vec(),
    );
    let knock = random_knock().unwrap();

    let first = Server::start(loopback(), certificate, knock, |_, _| {});
    let contact = first.contact;
    let mut dialer = Dialer::connect(contact.addr, contact.fingerprint, contact.knock).unwrap();
    wait_open(&mut dialer).unwrap();
    drop(dialer);
    drop(first.stop());

    let restored = Certificate::from_der(saved.0, saved.1);
    assert_eq!(restored.fingerprint(), contact.fingerprint);
    let second = Server::start(contact.addr, restored, knock, |_, _| {});
    assert_eq!(second.contact.addr, contact.addr);
    assert_eq!(second.contact.fingerprint, contact.fingerprint);

    let mut dialer = Dialer::connect(contact.addr, contact.fingerprint, contact.knock).unwrap();
    wait_open(&mut dialer).unwrap();
    second.stop();
}

/// Limits: the same exchange over IPv6 loopback. Skipped, with a note, on a
/// machine that has no `::1`.
#[test]
fn ipv6_loopback_works() {
    let v6: SocketAddr = "[::1]:0".parse().unwrap();
    if UdpSocket::bind(v6).is_err() {
        println!("skipped: no IPv6 loopback address on this machine");
        return;
    }
    let server = Server::start(
        v6,
        Certificate::generate().unwrap(),
        random_knock().unwrap(),
        |listener, events| {
            for event in events {
                if let LinkEvent::Message(id, data) = event {
                    assert!(listener.send(id, &data).unwrap());
                }
            }
        },
    );
    let contact = server.contact;
    assert!(contact.addr.is_ipv6());
    let mut dialer = Dialer::connect(contact.addr, contact.fingerprint, contact.knock).unwrap();
    wait_open(&mut dialer).unwrap();
    assert!(dialer.send(&cell(0, b'6')).unwrap());
    let start = Instant::now();
    let echoed = 'wait: loop {
        assert!(start.elapsed() < DEADLINE, "no echo");
        for event in dialer.step(Duration::from_millis(5)).unwrap() {
            if let LinkEvent::Message(_, data) = event {
                break 'wait data;
            }
        }
    };
    assert_eq!(echoed, cell(0, b'6'));
    server.stop();
}

/// A client that arrives after the listener has had nothing to do for a
/// while connects as quickly as one that arrives at once. It did not when
/// the listener kept a connection made ahead of time for the next client:
/// on a server that had been idle for most of a minute, the first attempt
/// never completed.
#[test]
fn a_client_after_an_idle_spell_connects_at_once() {
    let server = Server::start(
        loopback(),
        Certificate::generate().unwrap(),
        random_knock().unwrap(),
        |_, _| {},
    );
    let contact = server.contact;
    thread::sleep(Duration::from_secs(40));
    let started = Instant::now();
    let mut dialer = Dialer::connect(contact.addr, contact.fingerprint, contact.knock).unwrap();
    while !dialer.is_open() {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the link did not open promptly after the listener was idle"
        );
        dialer.step(Duration::from_millis(5)).unwrap();
    }
}
