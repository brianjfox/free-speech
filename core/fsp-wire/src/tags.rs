//! Domain-separation tags (Appendix G.1).
//!
//! Every signature and every hash with a distinct purpose begins with one of
//! these. `FSP` is a placeholder, like the name of the protocol.

/// Ticket hash.
pub const TICKET: &[u8] = b"FSP1/ticket";
/// Medallion seed and address.
pub const MEDALLION: &[u8] = b"FSP1/medallion";
/// Signed routing table.
pub const TABLE: &[u8] = b"FSP1/table";
/// Continuity statement.
pub const CONTINUITY: &[u8] = b"FSP1/continuity";
/// Service descriptor.
pub const SERVICES: &[u8] = b"FSP1/services";
/// Contact record.
pub const CONTACT: &[u8] = b"FSP1/contact";
/// Signed link description.
pub const DESCRIPTION: &[u8] = b"FSP1/description";
/// Session handshake secret.
pub const HANDSHAKE: &[u8] = b"FSP1/handshake";
/// Session key derivation.
pub const KEY: &[u8] = b"FSP1/key";
/// Session handshake confirmation.
pub const CONFIRM: &[u8] = b"FSP1/confirm";
/// Relay-cell chain value.
pub const CHAIN: &[u8] = b"FSP1/chain";
/// Connectivity-check user name of a directly reachable Peddler.
pub const ICE_UFRAG: &[u8] = b"FSP1/ice-ufrag";
/// Connectivity-check password of a directly reachable Peddler.
pub const ICE_PWD: &[u8] = b"FSP1/ice-pwd";
/// Connectivity-check password of a client connecting from a contact record.
pub const ICE_CLIENT: &[u8] = b"FSP1/ice-client";
