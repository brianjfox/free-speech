//! Wire encodings of the Free Speech protocol.
//!
//! Every byte layout in Appendix G of the whitepaper is implemented here and
//! nowhere else. The crate does no input or output, holds no keys, and builds
//! without the standard library, so that the on-chain payment program can
//! share the ticket layout and its hash with everything off-chain.
//!
//! Integers are unsigned and little-endian (Appendix G.1), with one exception
//! noted on [`ticket::wins`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod cell;
pub mod codec;
pub mod command;
pub mod contact;
#[cfg(feature = "alloc")]
pub mod control;
pub mod hash;
pub mod hostname;
#[cfg(feature = "alloc")]
pub mod link;
#[cfg(feature = "alloc")]
pub mod medallion;
#[cfg(feature = "alloc")]
pub mod message;
pub mod payload;
#[cfg(feature = "alloc")]
pub mod services;
#[cfg(feature = "alloc")]
pub mod table;
pub mod tags;
pub mod ticket;

mod error;

pub use error::WireError;

/// The protocol version carried when a session is opened (Appendix G.1).
pub const PROTOCOL_VERSION: u8 = 1;
