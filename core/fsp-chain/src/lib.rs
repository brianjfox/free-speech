//! Free Speech's Solana client.
//!
//! - [`build`] makes the payment program's instructions.
//! - [`rpc`] talks to a Solana node: reads accounts and the slot, and
//!   simulates, sends, and confirms transactions.
//! - [`local`] runs a validator on this machine, for tests.
//! - [`cycles`] follows the slot and the block hash of each Medallion
//!   cycle (whitepaper Section 5.3).
//! - [`deposit`] reads a customer's deposit and decides whether it backs
//!   a ticket (whitepaper Appendix D.5).
//!
//! Everything here blocks. A caller that must not wait, such as the
//! server's loop, runs it on a thread of its own.
//!
//! The account layouts and instruction encodings are the payment
//! program's, taken from its crate. The build plan has them move to
//! `fsp-wire` when the interface is fixed.

pub mod build;
pub mod cycles;
pub mod deposit;
pub mod local;
pub mod rpc;

pub use solana_address::Address;
pub use solana_instruction::Instruction;
pub use solana_keypair::Keypair;
pub use solana_signer::Signer;
