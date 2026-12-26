//! The Free Speech server daemon.
//!
//! This crate is the shell around [`fsp_seller::Seller`]: it owns the UDP
//! socket, the TCP connections a proxy makes, and the files that hold the
//! server's keys. All protocol decisions are made by the seller logic.
//!
//! The shell runs one thread for links and a few short-lived threads per
//! proxied TCP connection. It serves customers that connect directly,
//! keeps links to other servers it is told of, redeems winning tickets
//! if it charges ([`payments`]), can hold a place in a test Market
//! ([`market`]), and can found a Market or join one for itself, which
//! [`fsp_market::Member`] decides and [`server`] carries out.

pub mod address;
pub mod egress;
pub mod market;
pub mod payments;
pub mod platform;
pub mod server;
pub mod state;

/// Operating-system randomness as an entropy source for protocol code.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsEntropy;

impl fsp_proto::entropy::Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) {
        // There is no safe way to continue without randomness.
        getrandom::fill(buf).expect("the operating system's random generator failed");
    }
}
