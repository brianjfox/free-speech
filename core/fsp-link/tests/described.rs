//! Links made from descriptions that each end received through a third
//! party, as two sellers make a service link at a customer's request.
//! Real UDP sockets on the loopback interface.

use std::time::{Duration, Instant};

use fsp_link::direct::{
    Certificate, Dialer, LinkEvent, Listener, random_credentials, random_knock,
};

const DEADLINE: Duration = Duration::from_secs(20);

/// Steps both ends until the dialer's channel opens or closes, or time
/// runs out. Returns whether it opened, and what the listener saw.
fn run(listener: &mut Listener, dialer: &mut Dialer) -> (bool, Vec<LinkEvent>) {
    let start = Instant::now();
    let mut seen = Vec::new();
    while start.elapsed() < DEADLINE {
        seen.extend(listener.step(Duration::from_millis(2)).unwrap());
        match dialer.step(Duration::from_millis(2)) {
            Ok(events) => {
                if events.iter().any(|e| matches!(e, LinkEvent::Closed(_))) {
                    return (false, seen);
                }
            }
            Err(_) => return (false, seen),
        }
        if dialer.is_open() && seen.iter().any(|e| matches!(e, LinkEvent::Opened(_))) {
            return (true, seen);
        }
    }
    (false, seen)
}

fn listener() -> (Listener, Certificate) {
    let certificate = Certificate::generate().unwrap();
    let listener = Listener::bind(
        "127.0.0.1:0".parse().unwrap(),
        certificate.clone(),
        random_knock().unwrap(),
    )
    .unwrap();
    (listener, certificate)
}

#[test]
fn a_described_link_opens_and_carries_messages() {
    let (mut answerer, answer_certificate) = listener();
    let offer_certificate = Certificate::generate().unwrap();
    let (offered, answered) = (random_credentials().unwrap(), random_credentials().unwrap());
    assert!(answerer.expect(
        7,
        answered.clone(),
        offered.clone(),
        offer_certificate.fingerprint(),
        Duration::from_secs(30),
    ));
    let mut dialer = Dialer::connect_described(
        answerer.local_addr(),
        answer_certificate.fingerprint(),
        offered,
        answered,
        &offer_certificate,
    )
    .unwrap();
    let (opened, seen) = run(&mut answerer, &mut dialer);
    assert!(opened, "{seen:?}");
    let link = seen
        .iter()
        .find_map(|e| match e {
            LinkEvent::Opened(id) => Some(*id),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        answerer.peer_fingerprint(link).unwrap(),
        Some(offer_certificate.fingerprint())
    );

    assert!(dialer.send(b"over").unwrap());
    assert!(answerer.send(link, b"back").unwrap());
    let start = Instant::now();
    let (mut over, mut back) = (false, false);
    while !(over && back) && start.elapsed() < DEADLINE {
        for e in answerer.step(Duration::from_millis(2)).unwrap() {
            over |= e == LinkEvent::Message(link, b"over".to_vec());
        }
        for e in dialer.step(Duration::from_millis(2)).unwrap() {
            back |= matches!(e, LinkEvent::Message(_, m) if m == b"back");
        }
    }
    assert!(over && back);
}

#[test]
fn an_arrangement_serves_one_link_only() {
    let (mut answerer, answer_certificate) = listener();
    let offer_certificate = Certificate::generate().unwrap();
    let (offered, answered) = (random_credentials().unwrap(), random_credentials().unwrap());
    answerer.expect(
        7,
        answered.clone(),
        offered.clone(),
        offer_certificate.fingerprint(),
        Duration::from_secs(30),
    );
    let address = answerer.local_addr();
    let dial = || {
        Dialer::connect_described(
            address,
            answer_certificate.fingerprint(),
            offered.clone(),
            answered.clone(),
            &offer_certificate,
        )
    };

    let mut first = dial().unwrap();
    assert!(run(&mut answerer, &mut first).0);
    assert_eq!(answerer.link_count(), 1);
    // The same credentials again, from another socket, get nothing.
    let mut second = dial().unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        answerer.step(Duration::from_millis(2)).unwrap();
        let _ = second.step(Duration::from_millis(2));
        let _ = first.step(Duration::ZERO);
    }
    assert!(!second.is_open());
    assert_eq!(answerer.link_count(), 1);
}

#[test]
fn another_certificate_is_refused() {
    let (mut answerer, answer_certificate) = listener();
    let offer_certificate = Certificate::generate().unwrap();
    let impostor = Certificate::generate().unwrap();
    let (offered, answered) = (random_credentials().unwrap(), random_credentials().unwrap());
    answerer.expect(
        7,
        answered.clone(),
        offered.clone(),
        offer_certificate.fingerprint(),
        Duration::from_secs(30),
    );
    // The right credentials, as someone who read the descriptions in
    // passing would have, with a certificate of their own.
    let mut dialer = Dialer::connect_described(
        answerer.local_addr(),
        answer_certificate.fingerprint(),
        offered,
        answered,
        &impostor,
    )
    .unwrap();
    let start = Instant::now();
    let mut opened = false;
    while start.elapsed() < Duration::from_secs(3) {
        let events = answerer.step(Duration::from_millis(2)).unwrap();
        opened |= events.iter().any(|e| matches!(e, LinkEvent::Opened(_)));
        if dialer.step(Duration::from_millis(2)).is_err() {
            break;
        }
    }
    assert!(!opened, "a link opened for a certificate nobody described");
}

#[test]
fn an_arrangement_is_forgotten_when_its_time_is_up() {
    let (mut answerer, answer_certificate) = listener();
    let offer_certificate = Certificate::generate().unwrap();
    let (offered, answered) = (random_credentials().unwrap(), random_credentials().unwrap());
    answerer.expect(
        7,
        answered.clone(),
        offered.clone(),
        offer_certificate.fingerprint(),
        Duration::from_millis(50),
    );
    std::thread::sleep(Duration::from_millis(80));
    let mut dialer = Dialer::connect_described(
        answerer.local_addr(),
        answer_certificate.fingerprint(),
        offered,
        answered,
        &offer_certificate,
    )
    .unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        answerer.step(Duration::from_millis(2)).unwrap();
        let _ = dialer.step(Duration::from_millis(2));
    }
    assert!(!dialer.is_open());
    assert_eq!(answerer.link_count(), 0);
}
