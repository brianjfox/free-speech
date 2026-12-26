//! Links between nodes (whitepaper Appendix G.2).
//!
//! A link is a WebRTC peer connection that carries one data channel:
//! reliable, ordered, binary, and pre-negotiated with stream identifier 0.
//!
//! This crate currently holds the outcome of the WebRTC library trial (work
//! package 0.2): direct connection from a contact record, with no signaling
//! exchange, built on `str0m`. See `docs/trials/webrtc.md` for what was
//! shown and what was not.
//!
//! - [`credentials`] derives connectivity-check credentials from a knock
//!   value.
//! - [`direct`] has a [`direct::Listener`] that serves many clients on one
//!   UDP port and a [`direct::Dialer`] that connects to one.

pub mod credentials;
pub mod direct;
