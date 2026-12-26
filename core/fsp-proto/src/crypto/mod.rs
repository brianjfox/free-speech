//! The cryptography of sessions and relay cells (Appendix G.4, G.5, G.7).

pub mod handshake;
pub mod keys;
pub mod ratchet;
pub mod relay;

use core::fmt;

/// Why a cryptographic step failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// A public key is not a point on the curve.
    BadPublicKey,
    /// A Diffie-Hellman result was all zeros.
    ZeroSharedSecret,
    /// The seller's confirmation does not match the secret derived.
    BadConfirmation,
    /// A sealed message did not authenticate.
    NotAuthentic,
    /// A cell authenticated for no seller on the route.
    Unrecognized,
    /// A hop number beyond the end of the route.
    NoSuchHop,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadPublicKey => "public key is not a point on the curve",
            Self::ZeroSharedSecret => "key agreement produced zero",
            Self::BadConfirmation => "handshake confirmation does not match",
            Self::NotAuthentic => "sealed message did not authenticate",
            Self::Unrecognized => "cell authenticated for no seller on the route",
            Self::NoSuchHop => "no such hop on the route",
        })
    }
}

impl core::error::Error for CryptoError {}
