//! Direct connection (Appendix G.2): a link formed from a contact record
//! alone, with no signaling exchange.
//!
//! The [`Listener`] is the Peddler's end. It owns one UDP socket, a standing
//! DTLS certificate, and a knock value. It answers a connectivity check only
//! if the check's integrity code verifies under the credentials derived from
//! the knock value, and sends nothing in reply to anything else. It learns
//! each client's user name fragment from the first check that verifies.
//!
//! The [`Dialer`] is the client's end. It is given the address, the
//! certificate fingerprint, and the knock value, which are the fields of a
//! contact record that matter here.
//!
//! Both are blocking and single-threaded: the caller drives them by calling
//! `step` in a loop. This is trial code. It shows that the library can do
//! what the protocol needs. It is not the production event loop.

use std::fmt;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fsp_wire::hash::{Sha2, Sha256};
use str0m::channel::{ChannelConfig, ChannelId};
use str0m::config::{CryptoProvider, DtlsCert, Fingerprint};
use str0m::ice::StunMessage;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc, RtcError};

use crate::credentials::{self, IceCredentials, KNOCK_LEN};

/// The stream identifier of the one data channel on a link.
pub const CHANNEL_STREAM_ID: u16 = 0;

/// Largest datagram this code will read.
const MAX_DATAGRAM: usize = 2000;

/// Most bytes a link holds that the far end has not acknowledged. This is
/// also the most that can be in flight, so it caps a link's rate at this
/// many bytes per round trip: 2 MiB allows about 18 MB a second across an
/// ocean (115 ms). The library's default of 128 KiB allows about 1 MB a
/// second there, which is what was measured before this was set. It is
/// also memory a link can hold, so a server's worst case is this times
/// its links.
const SEND_BUFFER: usize = 2 * 1024 * 1024;

/// How many links a [`Listener`] holds at once unless told otherwise.
const DEFAULT_MAX_LINKS: usize = 1024;

/// Why a link operation failed.
#[derive(Debug)]
pub enum LinkError {
    /// The UDP socket failed.
    Io(io::Error),
    /// The WebRTC library reported an error. A certificate whose fingerprint
    /// does not match the contact record is reported this way.
    Rtc(RtcError),
    /// The operating system gave no random bytes.
    Random,
    /// A DTLS certificate could not be generated.
    Certificate,
    /// The listening address is unspecified (`0.0.0.0` or `::`). The address
    /// must be the one clients send to.
    UnspecifiedAddress,
    /// No link has the given identifier.
    UnknownLink,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::Rtc(e) => write!(f, "WebRTC error: {e}"),
            Self::Random => f.write_str("no random bytes available"),
            Self::Certificate => f.write_str("could not generate a DTLS certificate"),
            Self::UnspecifiedAddress => f.write_str("the listening address is unspecified"),
            Self::UnknownLink => f.write_str("no such link"),
        }
    }
}

impl std::error::Error for LinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Rtc(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for LinkError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<RtcError> for LinkError {
    fn from(e: RtcError) -> Self {
        Self::Rtc(e)
    }
}

/// A self-signed DTLS certificate and its private key, both in DER form.
///
/// The two byte strings are all there is to it, so a Peddler can write them
/// to disk and present the same certificate, with the same fingerprint, after
/// a restart.
#[derive(Clone)]
pub struct Certificate {
    certificate: Vec<u8>,
    private_key: Vec<u8>,
}

impl Certificate {
    /// Generates a new certificate.
    pub fn generate() -> Result<Self, LinkError> {
        let cert = provider()
            .dtls_provider
            .generate_certificate()
            .ok_or(LinkError::Certificate)?;
        Ok(Self {
            certificate: cert.certificate,
            private_key: cert.private_key,
        })
    }

    /// Rebuilds a certificate from the DER byte strings returned by
    /// [`Certificate::certificate_der`] and [`Certificate::private_key_der`].
    /// The bytes are not checked here. A bad pair shows up as a failed
    /// handshake.
    pub fn from_der(certificate: Vec<u8>, private_key: Vec<u8>) -> Self {
        Self {
            certificate,
            private_key,
        }
    }

    /// The certificate in DER form.
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate
    }

    /// The private key in DER form. Keep it secret.
    pub fn private_key_der(&self) -> &[u8] {
        &self.private_key
    }

    /// SHA-256 of the certificate, as published in a contact record.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha2::hashv(&[&self.certificate])
    }

    fn to_library(&self) -> DtlsCert {
        DtlsCert {
            certificate: self.certificate.clone(),
            private_key: self.private_key.clone(),
        }
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The private key is left out on purpose.
        f.debug_struct("Certificate")
            .field("certificate_len", &self.certificate.len())
            .finish_non_exhaustive()
    }
}

/// Returns a new random knock value.
pub fn random_knock() -> Result<[u8; KNOCK_LEN], LinkError> {
    let mut knock = [0u8; KNOCK_LEN];
    getrandom::fill(&mut knock).map_err(|_| LinkError::Random)?;
    Ok(knock)
}

/// Identifies one link of a [`Listener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkId(u64);

/// Something that happened on a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkEvent {
    /// The data channel is open. Messages can be sent.
    Opened(LinkId),
    /// A message arrived.
    Message(LinkId, Vec<u8>),
    /// The link is gone.
    Closed(LinkId),
}

/// One peer connection and its data channel.
struct Peer {
    id: LinkId,
    /// The tag of the arrangement the link was made by, if it was.
    tag: Option<u64>,
    rtc: Rtc,
    channel: ChannelId,
    open: bool,
    closed: bool,
}

impl Peer {
    /// Sends everything the connection wants sent, turns its events into
    /// [`LinkEvent`]s, and returns the time at which it next wants to be
    /// woken.
    fn pump(
        &mut self,
        socket: &UdpSocket,
        events: &mut Vec<LinkEvent>,
    ) -> Result<Instant, LinkError> {
        loop {
            match self.rtc.poll_output()? {
                Output::Timeout(at) => return Ok(at),
                Output::Transmit(t) => {
                    send_datagram(socket, &t.contents, t.destination);
                }
                Output::Event(Event::ChannelOpen(id, _)) if id == self.channel => {
                    self.open = true;
                    events.push(LinkEvent::Opened(self.id));
                }
                Output::Event(Event::ChannelData(data)) if data.id == self.channel => {
                    events.push(LinkEvent::Message(self.id, data.data));
                }
                Output::Event(
                    Event::Closed
                    | Event::ChannelClose(_)
                    | Event::IceConnectionStateChange(IceConnectionState::Disconnected),
                ) => {
                    self.closed = true;
                }
                Output::Event(_) => {}
            }
        }
    }

    /// Queues one binary message. Returns `false` if the send buffer is full
    /// or the channel is not open yet. The caller tries again after a `step`.
    fn send(&mut self, message: &[u8]) -> Result<bool, LinkError> {
        if !self.open || self.closed {
            return Ok(false);
        }
        match self.rtc.channel(self.channel) {
            Some(mut channel) => Ok(channel.write(true, message)?),
            None => Ok(false),
        }
    }

    /// SHA-256 of the certificate the other end presented, once the DTLS
    /// handshake has got that far.
    fn peer_fingerprint(&mut self) -> Option<[u8; 32]> {
        let api = self.rtc.direct_api();
        let fingerprint = api.remote_dtls_fingerprint()?;
        fingerprint.bytes.as_slice().try_into().ok()
    }
}

fn provider() -> CryptoProvider {
    str0m::crypto::from_feature_flags()
}

fn to_library_creds(creds: IceCredentials) -> IceCreds {
    IceCreds {
        ufrag: creds.ufrag,
        pass: creds.pwd,
    }
}

fn channel_config() -> ChannelConfig {
    // Reliable and ordered are the defaults. `negotiated` turns off the
    // in-band channel establishment protocol.
    ChannelConfig {
        negotiated: Some(CHANNEL_STREAM_ID),
        ..Default::default()
    }
}

/// The error a system gives when it has no room to queue a datagram for
/// sending.
#[cfg(any(target_os = "linux", target_os = "android"))]
const ENOBUFS: i32 = 105;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const ENOBUFS: i32 = 55;

/// Times the system had no room for a datagram, since the program began.
static SEND_WAITS: AtomicU64 = AtomicU64::new(0);
/// Datagrams given up on after waiting for room.
static SEND_DROPS: AtomicU64 = AtomicU64::new(0);

/// How often the system had no room for a datagram that a link wanted to
/// send, and how many datagrams were given up for it, since the program
/// began. For reports and for finding out why a link is slow.
pub fn send_pressure() -> (u64, u64) {
    (
        SEND_WAITS.load(Ordering::Relaxed),
        SEND_DROPS.load(Ordering::Relaxed),
    )
}

/// Sends one datagram.
///
/// A connection hands over as many datagrams at once as its congestion
/// window allows, which can be hundreds. Some systems, macOS among them,
/// do not make a UDP sender wait when the interface's queue is full: they
/// refuse the datagram. Treating that as loss makes the connection halve
/// its window for a loss the network never caused, again and again. So a
/// refusal is waited out, briefly, and only then counted as a loss, which
/// the protocols above repair. Any other error is a lost datagram at once.
fn send_datagram(socket: &UdpSocket, contents: &[u8], destination: SocketAddr) {
    for _ in 0..50 {
        match socket.send_to(contents, destination) {
            Ok(_) => return,
            Err(e)
                if e.raw_os_error() == Some(ENOBUFS) || e.kind() == io::ErrorKind::WouldBlock =>
            {
                SEND_WAITS.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_micros(200));
            }
            Err(_) => return,
        }
    }
    SEND_DROPS.fetch_add(1, Ordering::Relaxed);
}

/// Waits up to `wait` for one datagram. `Ok(None)` means nothing usable
/// arrived in that time.
fn receive(
    socket: &UdpSocket,
    buf: &mut [u8],
    wait: Duration,
) -> Result<Option<(usize, SocketAddr)>, LinkError> {
    if wait.is_zero() {
        // No waiting, but what has already arrived is still taken: a
        // caller that watches several sockets steps each with no wait.
        return Ok(receive_waiting(socket, buf));
    }
    socket.set_read_timeout(Some(wait))?;
    match socket.recv_from(buf) {
        Ok(received) => Ok(Some(received)),
        Err(e) => match e.kind() {
            io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused => Ok(None),
            _ => Err(e.into()),
        },
    }
}

/// The size asked for a socket's buffers, each way.
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// Asks the system for large buffers on a link's socket.
///
/// A connection sends in bursts as large as its congestion window, which
/// can be a megabyte or more. A receive buffer smaller than a burst drops
/// part of it, the sender takes the drops for congestion, and the link
/// crawls: Linux's default of 208 KiB halved a link's rate in one
/// measurement. The system may grant less than is asked. Linux grants at
/// most `net.core.rmem_max`, which the server's installer raises.
fn roomy(socket: &UdpSocket) {
    let socket = socket2::SockRef::from(socket);
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
}

/// Most datagrams taken from the socket in one step.
///
/// A step used to take one. Everything else a step does was then done
/// once per datagram, and on a busy link the system's receive buffer
/// filled and dropped what arrived in a burst. The sender took the drops
/// for congestion and slowed to a fraction of what the path could carry.
const BATCH: usize = 64;

/// Takes one datagram that has already arrived, without waiting.
fn receive_waiting(socket: &UdpSocket, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
    socket.set_nonblocking(true).ok()?;
    let received = socket.recv_from(buf).ok();
    // Sending relies on the socket waiting, so this must not be left on.
    let _ = socket.set_nonblocking(false);
    received
}

/// The Peddler's end: serves any number of clients on one UDP port.
pub struct Listener {
    socket: UdpSocket,
    local: SocketAddr,
    certificate: Certificate,
    knock: [u8; KNOCK_LEN],
    links: Vec<Peer>,
    expected: Vec<Expected>,
    max_links: usize,
    next_id: u64,
    buf: Vec<u8>,
}

/// A link another node has been told it may open, by a description
/// exchanged through a third party.
struct Expected {
    tag: u64,
    ours: IceCredentials,
    theirs: IceCredentials,
    fingerprint: [u8; 32],
    until: Instant,
}

/// Most described links a [`Listener`] waits for at once.
const EXPECTED_MAX: usize = 256;

/// Returns new random credentials for one end of a described link.
pub fn random_credentials() -> Result<IceCredentials, LinkError> {
    let mut random = [0u8; 24];
    getrandom::fill(&mut random).map_err(|_| LinkError::Random)?;
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    Ok(IceCredentials {
        ufrag: hex[..credentials::UFRAG_LEN].to_owned(),
        pwd: hex[credentials::UFRAG_LEN..].to_owned(),
    })
}

impl Listener {
    /// Prepares to accept one link from a node that holds this
    /// listener's description and whose own description was received
    /// through a third party.
    ///
    /// `ours` are the credentials this end put in its description,
    /// `theirs` and `fingerprint` come from the other end's. The other
    /// end must present the certificate with that fingerprint. The
    /// arrangement is forgotten after `patience`, or once it is used.
    /// Returns `false` if too many are already waiting. `tag` is
    /// whatever the caller wants to know the link by when it comes: see
    /// [`Listener::tag`].
    pub fn expect(
        &mut self,
        tag: u64,
        ours: IceCredentials,
        theirs: IceCredentials,
        fingerprint: [u8; 32],
        patience: Duration,
    ) -> bool {
        let now = Instant::now();
        self.expected.retain(|e| e.until > now);
        if self.expected.len() >= EXPECTED_MAX {
            return false;
        }
        self.expected.push(Expected {
            tag,
            ours,
            theirs,
            fingerprint,
            until: now + patience,
        });
        true
    }

    /// Binds `addr` and prepares to accept clients that hold `knock` and the
    /// fingerprint of `certificate`.
    ///
    /// `addr` must name a specific address, the one clients will send to.
    /// Port 0 asks the operating system to choose a port.
    pub fn bind(
        addr: SocketAddr,
        certificate: Certificate,
        knock: [u8; KNOCK_LEN],
    ) -> Result<Self, LinkError> {
        if addr.ip().is_unspecified() {
            return Err(LinkError::UnspecifiedAddress);
        }
        let socket = UdpSocket::bind(addr)?;
        roomy(&socket);
        let local = socket.local_addr()?;
        // Fails here, at start, if the certificate cannot be used.
        new_server_rtc(local, &certificate, credentials::peddler(&knock), None)?;
        Ok(Self {
            socket,
            local,
            certificate,
            knock,
            links: Vec::new(),
            expected: Vec::new(),
            max_links: DEFAULT_MAX_LINKS,
            next_id: 0,
            buf: vec![0; MAX_DATAGRAM],
        })
    }

    /// The address the listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// SHA-256 of the standing certificate.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.certificate.fingerprint()
    }

    /// The knock value.
    pub fn knock(&self) -> [u8; KNOCK_LEN] {
        self.knock
    }

    /// The number of links, open or still being set up.
    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    /// Sets how many links are held at once. A connectivity check from a new
    /// client is ignored while the listener is full.
    pub fn set_max_links(&mut self, max_links: usize) {
        self.max_links = max_links;
    }

    /// Waits up to `max_wait` for a datagram or a timer, handles it, and
    /// returns what happened on the links.
    pub fn step(&mut self, max_wait: Duration) -> Result<Vec<LinkEvent>, LinkError> {
        let mut events = Vec::new();
        let wake = self.pump_all(Instant::now() + max_wait, &mut events);

        let mut buf = std::mem::take(&mut self.buf);
        let wait = wake.saturating_duration_since(Instant::now());
        let received = receive(&self.socket, &mut buf, wait);
        let now = Instant::now();
        let routed = match received {
            Ok(Some((len, source))) => {
                let mut routed = self.route(now, source, &buf[..len], &mut events);
                // Then whatever else has arrived, without waiting.
                let mut more = BATCH - 1;
                while routed.is_ok() && more > 0 {
                    let Some((len, source)) = receive_waiting(&self.socket, &mut buf) else {
                        break;
                    };
                    routed = self.route(now, source, &buf[..len], &mut events);
                    more -= 1;
                }
                routed
            }
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        };
        self.buf = buf;
        routed?;

        for peer in &mut self.links {
            if peer.rtc.handle_input(Input::Timeout(now)).is_err() {
                peer.closed = true;
            }
        }
        self.pump_all(now, &mut events);
        Ok(events)
    }

    /// Queues one binary message on a link. Returns `false` if the link's
    /// send buffer is full or its channel is not open yet.
    pub fn send(&mut self, id: LinkId, message: &[u8]) -> Result<bool, LinkError> {
        self.peer(id)?.send(message)
    }

    /// SHA-256 of the certificate the client on this link presented, once
    /// the DTLS handshake has got that far. The listener accepts any client
    /// certificate. This only reports which one it saw.
    pub fn peer_fingerprint(&mut self, id: LinkId) -> Result<Option<[u8; 32]>, LinkError> {
        Ok(self.peer(id)?.peer_fingerprint())
    }

    /// The tag given to [`Listener::expect`] for the arrangement this
    /// link was made by, or `None` for a link from a contact record.
    pub fn tag(&self, id: LinkId) -> Option<u64> {
        self.links.iter().find(|p| p.id == id)?.tag
    }

    fn peer(&mut self, id: LinkId) -> Result<&mut Peer, LinkError> {
        self.links
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or(LinkError::UnknownLink)
    }

    /// Pumps every link, drops the ones that have ended, and returns the
    /// earliest wake-up time, which is no later than `latest`.
    fn pump_all(&mut self, latest: Instant, events: &mut Vec<LinkEvent>) -> Instant {
        let mut wake = latest;
        for peer in &mut self.links {
            match peer.pump(&self.socket, events) {
                Ok(at) => wake = wake.min(at),
                // An error on one link ends that link and no other.
                Err(_) => peer.closed = true,
            }
            if !peer.rtc.is_alive() {
                peer.closed = true;
            }
        }
        self.links.retain(|peer| {
            if peer.closed {
                events.push(LinkEvent::Closed(peer.id));
            }
            !peer.closed
        });
        wake
    }

    /// Gives one datagram to the link it belongs to. A datagram that belongs
    /// to no link and is not a verified connectivity check from a new client
    /// is dropped, and nothing is sent in reply.
    fn route(
        &mut self,
        now: Instant,
        source: SocketAddr,
        datagram: &[u8],
        events: &mut Vec<LinkEvent>,
    ) -> Result<(), LinkError> {
        // Unparseable datagrams are dropped.
        let Ok(receive) = Receive::new(Protocol::Udp, source, self.local, datagram) else {
            return Ok(());
        };
        let input = Input::Receive(now, receive);

        if let Some(peer) = self.links.iter_mut().find(|p| p.rtc.accepts(&input)) {
            // The connection checks integrity again and stays silent on
            // failure. An error here ends this link only.
            // The connection is emptied after each datagram: it holds
            // only so many that it has not been asked about.
            if peer.rtc.handle_input(input).is_err() || peer.pump(&self.socket, events).is_err() {
                peer.closed = true;
            }
            return Ok(());
        }

        // No link wants it. It may be the first check of a link this
        // listener agreed to through a third party.
        if let Some(i) = self.expected_by(datagram, now) {
            if self.links.len() >= self.max_links {
                return Ok(());
            }
            let expected = &self.expected[i];
            let mut rtc = new_server_rtc(
                self.local,
                &self.certificate,
                expected.ours.clone(),
                Some(expected.fingerprint),
            )?;
            if !rtc.accepts(&input) {
                return Ok(());
            }
            let expected = self.expected.swap_remove(i);
            rtc.direct_api()
                .set_remote_ice_credentials(to_library_creds(expected.theirs));
            let channel = rtc.direct_api().create_data_channel(channel_config());
            let mut peer = Peer {
                id: LinkId(self.next_id),
                tag: Some(expected.tag),
                rtc,
                channel,
                open: false,
                closed: false,
            };
            self.next_id += 1;
            if peer.rtc.handle_input(input).is_ok() {
                self.links.push(peer);
            }
            return Ok(());
        }

        // The only other thing a stranger may send is a binding
        // request whose user name is "<Peddler ufrag>:<client ufrag>" and
        // whose integrity code verifies under the Peddler's password.
        let Some(client) = client_of_binding_request(&self.knock, datagram) else {
            return Ok(());
        };
        if self.links.len() >= self.max_links {
            return Ok(());
        }
        // A connection made now, for this client. One made ahead of time
        // and kept for the next client does not keep: its clock starts
        // when it is made, and after the listener had been idle for some
        // seconds the first client to arrive was given a connection that
        // never completed. A new connection has the Peddler's credentials
        // and no remote credentials, so `accepts` checks the Peddler's
        // user name fragment and the integrity code, and nothing else.
        let mut rtc = new_server_rtc(
            self.local,
            &self.certificate,
            credentials::peddler(&self.knock),
            None,
        )?;
        if !rtc.accepts(&input) {
            return Ok(());
        }
        rtc.direct_api()
            .set_remote_ice_credentials(to_library_creds(client));
        let channel = rtc.direct_api().create_data_channel(channel_config());
        let mut peer = Peer {
            id: LinkId(self.next_id),
            tag: None,
            rtc,
            channel,
            open: false,
            closed: false,
        };
        self.next_id += 1;
        if peer.rtc.handle_input(input).is_ok() {
            self.links.push(peer);
        }
        Ok(())
    }
}

impl Listener {
    /// The described link a binding request belongs to, if any. The
    /// integrity code is not checked here.
    fn expected_by(&self, datagram: &[u8], now: Instant) -> Option<usize> {
        if self.expected.is_empty() {
            return None;
        }
        let message = StunMessage::parse(datagram).ok()?;
        if !message.is_binding_request() {
            return None;
        }
        let (ours, theirs) = message.split_username()?;
        self.expected
            .iter()
            .position(|e| e.until > now && e.ours.ufrag == ours && e.theirs.ufrag == theirs)
    }
}

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listener")
            .field("local", &self.local)
            .field("links", &self.links.len())
            .finish_non_exhaustive()
    }
}

/// If `datagram` parses as a binding request addressed to the Peddler that
/// published `knock`, returns the credentials of the client that sent it.
/// The integrity code is not checked here.
fn client_of_binding_request(knock: &[u8; KNOCK_LEN], datagram: &[u8]) -> Option<IceCredentials> {
    let message = StunMessage::parse(datagram).ok()?;
    if !message.is_binding_request() {
        return None;
    }
    // The user name of a check is "<receiver's ufrag>:<sender's ufrag>".
    let (ours, theirs) = message.split_username()?;
    if ours != credentials::peddler(knock).ufrag {
        return None;
    }
    credentials::client(knock, theirs)
}

/// Builds a connection for the answering end, ready for the other end's
/// first connectivity check. The other end's credentials are filled in
/// later. With a `fingerprint`, the other end must present the
/// certificate it names. Without one, any certificate is accepted, as
/// from a customer, who is not authenticated.
fn new_server_rtc(
    local: SocketAddr,
    certificate: &Certificate,
    ours: IceCredentials,
    fingerprint: Option<[u8; 32]>,
) -> Result<Rtc, LinkError> {
    let mut rtc = Rtc::builder()
        .set_sctp_max_buffered_amount(SEND_BUFFER)
        .set_crypto_provider(Arc::new(provider()))
        .set_dtls_cert(certificate.to_library())
        .set_local_ice_credentials(to_library_creds(ours))
        // Answer checks, never send them.
        .set_ice_lite(true)
        .set_fingerprint_verification(fingerprint.is_some())
        .build(Instant::now());
    rtc.add_local_candidate(Candidate::host(local, "udp").map_err(RtcError::from)?);

    let mut api = rtc.direct_api();
    api.set_ice_controlling(false);
    // The library refuses a DTLS handshake when no expected fingerprint has
    // been set, even with verification off. Any value satisfies it.
    api.set_remote_fingerprint(Fingerprint {
        hash_func: "sha-256".into(),
        bytes: fingerprint.map_or(vec![0; 32], |f| f.to_vec()),
    });
    api.start_dtls(false)?;
    api.start_sctp(false);
    Ok(rtc)
}

/// The client's end: one link to one Peddler.
pub struct Dialer {
    socket: UdpSocket,
    peer: Peer,
    buf: Vec<u8>,
    ufrag: String,
    local_fingerprint: [u8; 32],
}

impl Dialer {
    /// Starts connecting to the Peddler at `server` whose contact record
    /// carries `fingerprint` and `knock`. Nothing else is needed.
    ///
    /// The link is usable once [`Dialer::step`] returns
    /// [`LinkEvent::Opened`]. If the Peddler presents a certificate with a
    /// different fingerprint, `step` returns an error and the link never
    /// opens.
    pub fn connect(
        server: SocketAddr,
        fingerprint: [u8; 32],
        knock: [u8; KNOCK_LEN],
    ) -> Result<Self, LinkError> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| LinkError::Random)?;
        let ufrag = credentials::client_ufrag_from(random);
        let ours = credentials::client(&knock, &ufrag).expect("a generated fragment is valid");
        let theirs = credentials::peddler(&knock);
        Self::connect_with(server, fingerprint, ours, theirs, None)
    }

    /// Starts connecting to a node at `server` that has agreed to the
    /// link through a third party (see [`Listener::expect`]).
    ///
    /// `ours` are the credentials this end put in its description and
    /// `certificate` the one whose fingerprint it gave. `theirs` and
    /// `fingerprint` come from the other end's description.
    pub fn connect_described(
        server: SocketAddr,
        fingerprint: [u8; 32],
        ours: IceCredentials,
        theirs: IceCredentials,
        certificate: &Certificate,
    ) -> Result<Self, LinkError> {
        Self::connect_with(server, fingerprint, ours, theirs, Some(certificate))
    }

    fn connect_with(
        server: SocketAddr,
        fingerprint: [u8; 32],
        ours: IceCredentials,
        theirs: IceCredentials,
        certificate: Option<&Certificate>,
    ) -> Result<Self, LinkError> {
        let ufrag = ours.ufrag.clone();

        // The connectivity checks must name the local address that reaches
        // the server. A throwaway connected socket finds it. The working
        // socket is left unconnected, because some systems refuse `send_to`
        // on a connected UDP socket.
        let wildcard: SocketAddr = match server {
            SocketAddr::V4(_) => "0.0.0.0:0".parse(),
            SocketAddr::V6(_) => "[::]:0".parse(),
        }
        .expect("literal addresses parse");
        let probe = UdpSocket::bind(wildcard)?;
        probe.connect(server)?;
        let local_ip = probe.local_addr()?.ip();
        drop(probe);
        let socket = UdpSocket::bind(SocketAddr::new(local_ip, 0))?;
        roomy(&socket);
        let local = socket.local_addr()?;

        let mut builder = Rtc::builder()
            .set_sctp_max_buffered_amount(SEND_BUFFER)
            .set_crypto_provider(Arc::new(provider()))
            .set_local_ice_credentials(to_library_creds(ours));
        if let Some(certificate) = certificate {
            builder = builder.set_dtls_cert(certificate.to_library());
        }
        let mut rtc = builder.build(Instant::now());
        rtc.add_local_candidate(Candidate::host(local, "udp").map_err(RtcError::from)?);
        rtc.add_remote_candidate(Candidate::host(server, "udp").map_err(RtcError::from)?);

        let mut api = rtc.direct_api();
        api.set_ice_controlling(true);
        api.set_remote_ice_credentials(to_library_creds(theirs));
        // The library checks the Peddler's certificate against this and
        // fails the handshake on a mismatch.
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: fingerprint.to_vec(),
        });
        let local_fingerprint = api
            .local_dtls_fingerprint()
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| LinkError::Certificate)?;
        api.start_dtls(true)?;
        api.start_sctp(true);
        let channel = api.create_data_channel(channel_config());

        Ok(Self {
            socket,
            peer: Peer {
                id: LinkId(0),
                tag: None,
                rtc,
                channel,
                open: false,
                closed: false,
            },
            buf: vec![0; MAX_DATAGRAM],
            ufrag,
            local_fingerprint,
        })
    }

    /// The user name fragment this client chose.
    pub fn ufrag(&self) -> &str {
        &self.ufrag
    }

    /// SHA-256 of the certificate this client presents. It is generated
    /// anew for every `Dialer`.
    pub fn local_fingerprint(&self) -> [u8; 32] {
        self.local_fingerprint
    }

    /// Tells whether the data channel is open.
    pub fn is_open(&self) -> bool {
        self.peer.open && !self.peer.closed
    }

    /// Waits up to `max_wait` for a datagram or a timer, handles it, and
    /// returns what happened on the link.
    pub fn step(&mut self, max_wait: Duration) -> Result<Vec<LinkEvent>, LinkError> {
        let mut events = Vec::new();
        let wake = self
            .peer
            .pump(&self.socket, &mut events)?
            .min(Instant::now() + max_wait);

        let wait = wake.saturating_duration_since(Instant::now());
        let mut received = receive(&self.socket, &mut self.buf, wait)?;
        let now = Instant::now();
        let local = self.socket.local_addr()?;
        // The datagram waited for, then whatever else has arrived.
        let mut more = BATCH;
        while let Some((len, source)) = received {
            if let Ok(receive) = Receive::new(Protocol::Udp, source, local, &self.buf[..len]) {
                self.peer.rtc.handle_input(Input::Receive(now, receive))?;
                // The connection is emptied after each datagram: it
                // holds only so many that it has not been asked about.
                self.peer.pump(&self.socket, &mut events)?;
            }
            more -= 1;
            if more == 0 {
                break;
            }
            received = receive_waiting(&self.socket, &mut self.buf);
        }
        self.peer.rtc.handle_input(Input::Timeout(now))?;
        self.peer.pump(&self.socket, &mut events)?;
        if self.peer.closed || !self.peer.rtc.is_alive() {
            self.peer.closed = true;
            events.push(LinkEvent::Closed(self.peer.id));
        }
        Ok(events)
    }

    /// Queues one binary message. Returns `false` if the send buffer is
    /// full or the channel is not open yet.
    pub fn send(&mut self, message: &[u8]) -> Result<bool, LinkError> {
        self.peer.send(message)
    }
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialer")
            .field("ufrag", &self.ufrag)
            .field("open", &self.peer.open)
            .finish_non_exhaustive()
    }
}
