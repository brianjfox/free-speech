//! The record of what the tunnel did not carry (PRD TUN-5, MAC-6).
//!
//! The record is the only place the tunnel keeps anything about
//! destinations beyond the name table, and it is held in memory only. The
//! tunnel never logs. The embedder must not write what it reads here to
//! disk or to the system log (PRD PRV-3).

use std::collections::VecDeque;

/// Why something was not carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// A TCP flow whose first bytes were not a TLS ClientHello, or whose
    /// application sent no complete ClientHello within the bound on bytes
    /// or time.
    NotTls,
    /// A TCP flow that began with a ClientHello naming a different server
    /// than the name its address stands for, or naming none.
    TlsCheck,
    /// A UDP datagram other than a DNS query to the tunnel and other than
    /// QUIC.
    Udp,
    /// A UDP datagram to port 443, answered with "port unreachable" so
    /// that the application falls back to TCP.
    Quic,
    /// A TCP flow to an address that stands for no host name.
    NoHostName,
    /// A flow the proxy refused. Reported by the embedder.
    Refused,
    /// A flow that failed on the far side. Reported by the embedder.
    Failed,
    /// A TCP flow refused because the flow table was full.
    TooManyFlows,
}

impl Reason {
    /// Every reason, in the order of [`Counters`]' fields.
    pub const ALL: [Reason; 8] = [
        Reason::NotTls,
        Reason::TlsCheck,
        Reason::Udp,
        Reason::Quic,
        Reason::NoHostName,
        Reason::Refused,
        Reason::Failed,
        Reason::TooManyFlows,
    ];
}

/// Counts since the tunnel was created.
///
/// The per-reason counts are of flow attempts for TCP (one per connection
/// attempt) and of datagrams for UDP and QUIC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// See [`Reason::NotTls`].
    pub not_tls: u64,
    /// See [`Reason::TlsCheck`].
    pub tls_check: u64,
    /// See [`Reason::Udp`].
    pub udp: u64,
    /// See [`Reason::Quic`].
    pub quic: u64,
    /// See [`Reason::NoHostName`].
    pub no_host_name: u64,
    /// See [`Reason::Refused`].
    pub refused: u64,
    /// See [`Reason::Failed`].
    pub failed: u64,
    /// See [`Reason::TooManyFlows`].
    pub too_many_flows: u64,
    /// Flows reported to the embedder with [`crate::Event::FlowOpened`].
    pub flows_opened: u64,
    /// DNS queries answered.
    pub dns_answered: u64,
    /// Packets dropped without a record of their own: malformed packets
    /// and DNS queries, fragments, protocols other than TCP and UDP, and
    /// ICMP other than an echo request to the tunnel's own address.
    pub ignored: u64,
    /// Packets from the operating system dropped because the queue of
    /// packets waiting for [`crate::Tunnel::poll_packet`] was full. The
    /// sender retransmits, as it would on a congested link.
    pub queue_full: u64,
}

impl Counters {
    /// The count for one reason.
    pub fn of(&self, reason: Reason) -> u64 {
        match reason {
            Reason::NotTls => self.not_tls,
            Reason::TlsCheck => self.tls_check,
            Reason::Udp => self.udp,
            Reason::Quic => self.quic,
            Reason::NoHostName => self.no_host_name,
            Reason::Refused => self.refused,
            Reason::Failed => self.failed,
            Reason::TooManyFlows => self.too_many_flows,
        }
    }

    fn slot(&mut self, reason: Reason) -> &mut u64 {
        match reason {
            Reason::NotTls => &mut self.not_tls,
            Reason::TlsCheck => &mut self.tls_check,
            Reason::Udp => &mut self.udp,
            Reason::Quic => &mut self.quic,
            Reason::NoHostName => &mut self.no_host_name,
            Reason::Refused => &mut self.refused,
            Reason::Failed => &mut self.failed,
            Reason::TooManyFlows => &mut self.too_many_flows,
        }
    }
}

/// One entry in the list of recent drops.
///
/// Repeats of the same reason, host, and port share one entry, so that an
/// application retrying one connection does not push everything else out
/// of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    /// Why it was not carried.
    pub reason: Reason,
    /// The host name, if the destination address stood for one.
    pub host: Option<String>,
    /// The destination port.
    pub port: u16,
    /// How many times this has happened.
    pub count: u64,
    /// The time of the latest, as the embedder's clock gave it.
    pub last_micros: u64,
}

/// A copy of the record at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Counts since the tunnel was created.
    pub counters: Counters,
    /// Recent drops, oldest first. At most
    /// [`crate::Config::recent_drops_max`] entries.
    pub recent: Vec<Dropped>,
    /// TCP flows in the flow table now, including those still being
    /// checked and those finishing their close.
    pub flows: usize,
    /// Host names in the synthetic address table now.
    pub names: usize,
}

/// The counters and the bounded list.
pub(crate) struct Recorder {
    pub(crate) counters: Counters,
    recent: VecDeque<Dropped>,
    max: usize,
}

impl Recorder {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            counters: Counters::default(),
            recent: VecDeque::new(),
            max,
        }
    }

    pub(crate) fn record(&mut self, reason: Reason, host: Option<&str>, port: u16, now: u64) {
        *self.counters.slot(reason) += 1;
        if self.max == 0 {
            return;
        }
        let same = self
            .recent
            .iter()
            .position(|d| d.reason == reason && d.port == port && d.host.as_deref() == host);
        let mut entry = match same.and_then(|at| self.recent.remove(at)) {
            Some(entry) => entry,
            None => Dropped {
                reason,
                host: host.map(str::to_string),
                port,
                count: 0,
                last_micros: now,
            },
        };
        entry.count += 1;
        entry.last_micros = now;
        if self.recent.len() >= self.max {
            self.recent.pop_front();
        }
        self.recent.push_back(entry);
    }

    pub(crate) fn recent(&self) -> Vec<Dropped> {
        self.recent.iter().cloned().collect()
    }
}
