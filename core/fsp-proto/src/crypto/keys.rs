//! Signatures, key agreement, and the conversion between them
//! (Appendix G.1).
//!
//! A node has Ed25519 keys only. Its X25519 key for key agreement is
//! derived from the Ed25519 key by the standard map between the two forms
//! of the curve.

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use super::CryptoError;

/// The public key of an Ed25519 secret key.
pub fn ed25519_public(secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret).verifying_key().to_bytes()
}

/// Signs `message`.
pub fn sign(secret: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    SigningKey::from_bytes(secret).sign(message).to_bytes()
}

/// Checks a signature.
///
/// The strict rule is used: keys of small order and non-canonical
/// encodings are refused, so that a signature has one meaning to every
/// verifier.
pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(public) {
        Ok(key) => key
            .verify_strict(message, &Signature::from_bytes(signature))
            .is_ok(),
        Err(_) => false,
    }
}

/// X25519: the shared value for a secret scalar and a public point.
pub fn x25519(secret: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint(*public).mul_clamped(*secret).to_bytes()
}

/// The X25519 public key of a secret scalar.
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/// The X25519 public key that corresponds to an Ed25519 public key.
pub fn x25519_public_from_ed25519(public: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    CompressedEdwardsY(*public)
        .decompress()
        .map(|point| point.to_montgomery().to_bytes())
        .ok_or(CryptoError::BadPublicKey)
}

/// The X25519 secret scalar that corresponds to an Ed25519 secret key.
pub fn x25519_secret_from_ed25519(secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(SigningKey::from_bytes(secret).to_scalar_bytes())
}

/// Whether a Diffie-Hellman result is all zeros, compared without
/// branching on the secret.
pub(crate) fn is_zero(bytes: &[u8; 32]) -> bool {
    bytes.iter().fold(0u8, |acc, b| acc | b) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        assert_eq!(s.len(), 2 * N);
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// The key agreement example of RFC 7748, Section 6.1.
    #[test]
    fn x25519_matches_rfc_7748() {
        let a = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let a_pub = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let b = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let b_pub = unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519_public(&a), a_pub);
        assert_eq!(x25519_public(&b), b_pub);
        assert_eq!(x25519(&a, &b_pub), shared);
        assert_eq!(x25519(&b, &a_pub), shared);
    }

    /// The first test of RFC 8032, Section 7.1.
    #[test]
    fn ed25519_matches_rfc_8032() {
        let secret = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let public = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let signature: [u8; 64] = unhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert_eq!(ed25519_public(&secret), public);
        assert_eq!(sign(&secret, b""), signature);
        assert!(verify(&public, b"", &signature));
        assert!(!verify(&public, b"x", &signature));
        let mut bad = signature;
        bad[0] ^= 1;
        assert!(!verify(&public, b"", &bad));
    }

    #[test]
    fn converted_keys_agree() {
        // Two Ed25519 identities agree on a shared value through their
        // converted keys, and each converted public key is the public key
        // of the converted secret.
        let a = [0x11; 32];
        let b = [0x22; 32];
        let a_x = x25519_secret_from_ed25519(&a);
        let b_x = x25519_secret_from_ed25519(&b);
        let a_pub = x25519_public_from_ed25519(&ed25519_public(&a)).unwrap();
        let b_pub = x25519_public_from_ed25519(&ed25519_public(&b)).unwrap();
        assert_eq!(x25519_public(&a_x), a_pub);
        assert_eq!(x25519_public(&b_x), b_pub);
        assert_eq!(x25519(&a_x, &b_pub), x25519(&b_x, &a_pub));
    }

    #[test]
    fn a_key_off_the_curve_is_refused() {
        // Find a y with no matching x. About half of all values qualify.
        let mut refused = 0;
        for i in 0..32u8 {
            let mut y = [0u8; 32];
            y[0] = i;
            if x25519_public_from_ed25519(&y).is_err() {
                refused += 1;
                assert!(!verify(&y, b"m", &[0; 64]));
            }
        }
        assert!(refused > 0);
    }

    #[test]
    fn small_order_keys_are_refused_for_signatures() {
        // The identity point, y = 1.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(!verify(&identity, b"m", &[0; 64]));
        // And key agreement with the corresponding Montgomery point is zero.
        let u = x25519_public_from_ed25519(&identity).unwrap();
        assert!(is_zero(&x25519(&[0x33; 32], &u)));
    }
}
