//! Protocol logic that does no input or output (whitepaper Appendix G).
//!
//! Nothing here opens a socket, reads a clock, or draws random numbers.
//! Callers pass in the bytes received, the current slot, and fresh
//! randomness, and get back what to send. That keeps every step testable
//! with fixed inputs and lets one process simulate many nodes.

pub mod crypto;
pub mod entropy;
pub mod flow;
pub mod medallion;
pub mod ring;
pub mod table;
