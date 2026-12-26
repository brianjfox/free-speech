//! A headless customer for end-to-end tests.
//!
//! It connects to a server from a contact record alone, opens a session,
//! checks the server's descriptor, opens one stream through the server to
//! a host, sends a request, and collects the reply. It is the smallest
//! program that exercises a real server over a real link.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use fsp_customer::{Action, Customer, Event};
use fsp_link::direct::{Dialer, LinkEvent};
use fsp_proto::crypto::keys::verify;
use fsp_proto::entropy::Entropy;
use fsp_wire::cell::{CELL_LEN, KeyType};
use fsp_wire::contact::ContactRecord;
use fsp_wire::hash::Sha2;
use fsp_wire::message::{EndReason, Message};
use fsp_wire::services::ServiceDescriptor;

/// Operating-system randomness.
struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) {
        getrandom::fill(buf).expect("the operating system's random generator failed");
    }
}

/// Why a fetch failed.
#[derive(Debug)]
pub enum FetchError {
    /// The contact record's signature does not verify.
    BadContactRecord,
    /// The link could not be made or broke.
    Link(String),
    /// The server's descriptor is not signed by the key in the contact
    /// record, or names a different continuity key.
    BadDescriptor,
    /// The route closed before the fetch finished.
    RouteClosed {
        /// The server's reason code, if it gave one.
        reason: Option<u8>,
        /// Whether a cell arrived that the server could not have sent.
        broken: bool,
    },
    /// The proxy ended the stream before connecting it.
    Refused(EndReason),
    /// The server sent an error.
    Server(Box<Message>),
    /// Nothing more happened before the deadline.
    TimedOut(&'static str),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadContactRecord => f.write_str("contact record signature does not verify"),
            Self::Link(e) => write!(f, "link: {e}"),
            Self::BadDescriptor => f.write_str("service descriptor does not verify"),
            Self::RouteClosed { reason, broken } => {
                write!(f, "route closed (reason {reason:?}, broken {broken})")
            }
            Self::Refused(reason) => write!(f, "stream refused: {reason:?}"),
            Self::Server(m) => write!(f, "server error: {m:?}"),
            Self::TimedOut(stage) => write!(f, "timed out while {stage}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// What a fetch returned.
#[derive(Debug)]
pub struct Fetched {
    /// The server's descriptor, verified.
    pub descriptor: ServiceDescriptor,
    /// Every byte the host sent before the stream ended.
    pub response: Vec<u8>,
    /// Why the stream ended.
    pub end: EndReason,
}

/// Checks a contact record's signature.
pub fn contact_is_authentic(record: &ContactRecord) -> bool {
    verify(
        &record.continuity_key,
        &record.signing_digest::<Sha2>(),
        &record.signature,
    )
}

fn socket_addr(record: &ContactRecord) -> SocketAddr {
    let v6 = Ipv6Addr::from(record.address);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, record.port)
}

/// Connects to the server in `record`, opens a stream through it to
/// `host` on `port`, sends `request`, and returns what comes back until
/// the stream ends.
pub fn fetch(
    record: &ContactRecord,
    host: &str,
    port: u16,
    request: &[u8],
    timeout: Duration,
) -> Result<Fetched, FetchError> {
    if !contact_is_authentic(record) {
        return Err(FetchError::BadContactRecord);
    }
    let deadline = Instant::now() + timeout;
    let mut dialer = Dialer::connect(socket_addr(record), record.fingerprint, record.knock)
        .map_err(|e| FetchError::Link(e.to_string()))?;
    let mut ticket_secret = [0u8; 32];
    OsEntropy.fill(&mut ticket_secret);
    let mut customer = Customer::new(ticket_secret, Box::new(OsEntropy));

    const LINK: u32 = 1;
    let mut outbox: VecDeque<Box<[u8; CELL_LEN]>> = VecDeque::new();
    let mut stage = "connecting";
    let mut route = None;
    let mut stream = None;
    let mut descriptor = None;
    let mut connected = false;
    let mut sent = 0;
    let mut response = Vec::new();

    loop {
        if Instant::now() > deadline {
            return Err(FetchError::TimedOut(stage));
        }
        let events = dialer
            .step(Duration::from_millis(2))
            .map_err(|e| FetchError::Link(e.to_string()))?;
        for event in events {
            match event {
                LinkEvent::Opened(_) => {
                    customer.link_up(LINK, true);
                    route = Some(
                        customer
                            .open_route(LINK, &record.continuity_key, KeyType::Continuity)
                            .map_err(|e| FetchError::Link(e.to_string()))?,
                    );
                    stage = "opening a session";
                }
                LinkEvent::Message(_, data) => {
                    if let Ok(cell) = <&[u8; CELL_LEN]>::try_from(&data[..]) {
                        customer.handle_cell(LINK, cell);
                    }
                }
                LinkEvent::Closed(_) => return Err(FetchError::Link("link closed".into())),
            }
        }

        while let Some(event) = customer.poll_event() {
            match event {
                Event::Extended { route, .. } => {
                    customer
                        .send(route, 0, &Message::ServicesGet)
                        .map_err(|e| FetchError::Link(e.to_string()))?;
                    stage = "waiting for the service descriptor";
                }
                Event::Message { route, message, .. } => match *message {
                    Message::Services(d) => {
                        // With no Medallion to check against, the
                        // descriptor must be signed by the continuity key
                        // the contact record vouches for.
                        let authentic = d.continuity_key == record.continuity_key
                            && d.signing_digest::<Sha2>().is_ok_and(|digest| {
                                verify(&record.continuity_key, &digest, &d.signature)
                            });
                        if !authentic {
                            return Err(FetchError::BadDescriptor);
                        }
                        descriptor = Some(d);
                        stream = Some(
                            customer
                                .begin(route, host, port)
                                .map_err(|e| FetchError::Link(e.to_string()))?,
                        );
                        stage = "waiting for the proxy to connect";
                    }
                    other => return Err(FetchError::Server(Box::new(other))),
                },
                Event::StreamConnected { .. } => {
                    connected = true;
                    stage = "exchanging data";
                }
                Event::StreamData {
                    route,
                    stream,
                    data,
                } => {
                    response.extend_from_slice(&data);
                    customer.stream_flushed(route, stream, 1);
                }
                Event::StreamWritable { .. } => {}
                Event::StreamEnded { reason, .. } => {
                    if !connected {
                        return Err(FetchError::Refused(reason));
                    }
                    if let Some(route) = route {
                        customer.close_route(route);
                    }
                    flush(&mut customer, &mut dialer, &mut outbox);
                    return Ok(Fetched {
                        descriptor: descriptor.expect("a stream implies a descriptor"),
                        response,
                        end: reason,
                    });
                }
                Event::Closed { reason, broken, .. } => {
                    return Err(FetchError::RouteClosed { reason, broken });
                }
            }
        }

        if connected
            && sent < request.len()
            && let (Some(route), Some(stream)) = (route, stream)
        {
            sent += customer
                .stream_send(route, stream, &request[sent..])
                .map_err(|e| FetchError::Link(e.to_string()))?;
        }
        flush(&mut customer, &mut dialer, &mut outbox);
    }
}

/// Moves the customer's cells onto the link, keeping what does not fit.
fn flush(customer: &mut Customer, dialer: &mut Dialer, outbox: &mut VecDeque<Box<[u8; CELL_LEN]>>) {
    while let Some(Action::Send { cell, .. }) = customer.poll_action() {
        outbox.push_back(cell);
    }
    while let Some(cell) = outbox.front() {
        match dialer.send(&cell[..]) {
            Ok(true) => {
                outbox.pop_front();
            }
            _ => break,
        }
    }
}

/// Decodes a contact record from hexadecimal.
pub fn contact_from_hex(hex: &str) -> Option<ContactRecord> {
    let hex = hex.trim();
    if hex.len() != 2 * fsp_wire::contact::CONTACT_LEN || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; fsp_wire::contact::CONTACT_LEN];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    ContactRecord::decode(&bytes).ok()
}
