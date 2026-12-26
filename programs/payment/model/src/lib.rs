//! Reference model of the payment program.
//!
//! This is a plain Rust statement of the rules the on-chain program is to
//! follow (whitepaper Section 7.5 and Appendix D; build plan Section 2),
//! with no Solana in it. It serves three purposes: the fuzzer compares the
//! real program against it after every step, the server and clients can
//! use it to predict the outcome of a transaction without a validator, and
//! it is the first thing for an auditor to read.
//!
//! - [`Ledger`] holds the state and has one method per instruction.
//! - [`Params`] holds every rule the whitepaper has not yet settled, each
//!   with a provisional value.
//! - [`check_invariants`] and [`check_step`] are the invariants of Section
//!   6 of the plan.
//!
//! The ticket hash, the win test, and the decay arithmetic are those of
//! `fsp-wire`, which the program itself compiles. Nothing here repeats
//! them.
//!
//! What the model leaves out: instruction encodings and the real seeds of
//! program-derived addresses (P-0.5), transaction fees, the measurement of
//! compute, and the features of the newer token program.

pub mod error;
pub mod instruction;
pub mod invariants;
pub mod ledger;
pub mod params;

pub use error::{Error, TxError};
pub use instruction::{Instruction, Key, Outcome, Signers, Transaction, TxInstruction};
pub use invariants::{Violation, check_invariants, check_step};
pub use ledger::{AssumeValid, Ed25519Verifier, Ledger};
pub use params::Params;

#[cfg(test)]
mod tests;
