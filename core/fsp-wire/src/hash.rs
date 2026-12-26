//! SHA-256, behind a trait.
//!
//! Off-chain code uses the [`Sha2`] implementation. The on-chain program
//! implements [`Sha256`] with the Solana system call, so that both compute
//! the same ticket hash from the same code.

/// A SHA-256 digest.
pub type Digest = [u8; 32];

/// A way to compute SHA-256 over the concatenation of several byte strings.
pub trait Sha256 {
    /// Returns the digest of `parts` concatenated in order.
    fn hashv(parts: &[&[u8]]) -> Digest;
}

/// SHA-256 from the `sha2` crate.
#[cfg(feature = "sha2")]
#[derive(Debug, Clone, Copy)]
pub struct Sha2;

#[cfg(feature = "sha2")]
impl Sha256 for Sha2 {
    fn hashv(parts: &[&[u8]]) -> Digest {
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(hasher.finalize().as_slice());
        out
    }
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;

    #[test]
    fn empty_input_matches_the_published_digest() {
        let expected = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(Sha2::hashv(&[]), expected);
    }

    #[test]
    fn parts_are_concatenated() {
        assert_eq!(Sha2::hashv(&[b"ab", b"c"]), Sha2::hashv(&[b"abc"]));
    }
}
