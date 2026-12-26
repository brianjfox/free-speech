//! Medallions and continuity statements (Appendix C and G.9).

use alloc::vec::Vec;

use crate::WireError;
use crate::codec::{Reader, Wire, put_var_bytes};
use crate::hash::{Digest, Sha256};
use crate::tags;

/// Longest Equihash solution accepted, in bytes. The real bound depends on
/// the network's parameters, which the caller checks. This one only limits
/// what a peer can make a receiver hold.
pub const SOLUTION_MAX: usize = 2048;

/// A Medallion: proof that a key did work bound to one cycle's block hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Medallion {
    /// Cycle number: the slot number divided by the cycle length.
    pub cycle: u64,
    /// Block hash of the first slot of the cycle that contains a block.
    pub block_hash: [u8; 32],
    /// The Peddler's Ed25519 public key.
    pub public_key: [u8; 32],
    /// Signature of the block hash under that key.
    pub signature: [u8; 64],
    /// The Equihash solution in the compact encoding for the network's
    /// parameters.
    pub solution: Vec<u8>,
}

impl Medallion {
    /// The proof-of-work input: `h(block hash || public key || signature)`.
    pub fn seed<H: Sha256>(&self) -> Digest {
        H::hashv(&[&self.block_hash, &self.public_key, &self.signature])
    }

    /// The Market address of a Peddler whose founding Medallion this is:
    /// the tagged hash of the canonical encoding.
    pub fn address<H: Sha256>(&self) -> Result<Digest, WireError> {
        Ok(H::hashv(&[tags::MEDALLION, &self.to_bytes()?]))
    }
}

impl Wire for Medallion {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if self.solution.len() > SOLUTION_MAX {
            return Err(WireError::TooLong);
        }
        out.extend_from_slice(&self.cycle.to_le_bytes());
        out.extend_from_slice(&self.block_hash);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        put_var_bytes(out, &self.solution)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let cycle = r.u64()?;
        let block_hash = r.array()?;
        let public_key = r.array()?;
        let signature = r.array()?;
        let solution = r.var_bytes()?;
        if solution.len() > SOLUTION_MAX {
            return Err(WireError::TooLong);
        }
        Ok(Self {
            cycle,
            block_hash,
            public_key,
            signature,
            solution: solution.to_vec(),
        })
    }
}

/// Length of a continuity statement.
pub const CONTINUITY_LEN: usize = 128;

/// The two signatures that tie a Peddler's position to its continuity key
/// (Appendix C). Customers check it. It plays no part in admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContinuityStatement {
    /// By the continuity key, over [`ContinuityStatement::continuity_message`].
    pub by_continuity: [u8; 64],
    /// By the Medallion key, over [`ContinuityStatement::medallion_message`].
    pub by_medallion: [u8; 64],
}

impl ContinuityStatement {
    /// What the continuity key signs: the tag, the founding cycle, and the
    /// Medallion key.
    pub fn continuity_message(founding_cycle: u64, medallion_key: &[u8; 32]) -> Vec<u8> {
        let mut m = Vec::with_capacity(tags::CONTINUITY.len() + 40);
        m.extend_from_slice(tags::CONTINUITY);
        m.extend_from_slice(&founding_cycle.to_le_bytes());
        m.extend_from_slice(medallion_key);
        m
    }

    /// What the Medallion key signs: the tag and the continuity key.
    pub fn medallion_message(continuity_key: &[u8; 32]) -> Vec<u8> {
        let mut m = Vec::with_capacity(tags::CONTINUITY.len() + 32);
        m.extend_from_slice(tags::CONTINUITY);
        m.extend_from_slice(continuity_key);
        m
    }
}

impl Wire for ContinuityStatement {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        out.extend_from_slice(&self.by_continuity);
        out.extend_from_slice(&self.by_medallion);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            by_continuity: r.array()?,
            by_medallion: r.array()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> Medallion {
        Medallion {
            cycle: 77,
            block_hash: [1; 32],
            public_key: [2; 32],
            signature: [3; 64],
            solution: alloc::vec![4; 68],
        }
    }

    #[test]
    fn round_trip_and_layout() {
        let m = sample();
        let bytes = m.to_bytes().unwrap();
        assert_eq!(bytes.len(), 8 + 32 + 32 + 64 + 2 + 68);
        assert_eq!(&bytes[..8], &77u64.to_le_bytes());
        assert_eq!(&bytes[136..138], &[68, 0]);
        assert_eq!(Medallion::from_bytes(&bytes).unwrap(), m);
    }

    #[test]
    fn rejects_truncation_trailing_bytes_and_oversize() {
        let bytes = sample().to_bytes().unwrap();
        assert_eq!(
            Medallion::from_bytes(&bytes[..bytes.len() - 1]),
            Err(WireError::Truncated)
        );
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(Medallion::from_bytes(&long), Err(WireError::TrailingBytes));
        let mut m = sample();
        m.solution = alloc::vec![0; SOLUTION_MAX + 1];
        assert_eq!(m.to_bytes(), Err(WireError::TooLong));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn address_depends_on_every_field() {
        use crate::hash::Sha2;
        let base = sample();
        let a = base.address::<Sha2>().unwrap();
        let mut m = base.clone();
        m.cycle += 1;
        assert_ne!(m.address::<Sha2>().unwrap(), a);
        let mut m = base.clone();
        m.solution[0] ^= 1;
        assert_ne!(m.address::<Sha2>().unwrap(), a);
        let mut m = base.clone();
        m.signature[63] ^= 1;
        assert_ne!(m.address::<Sha2>().unwrap(), a);
        // The seed does not cover the solution, which is computed from it.
        let mut m = base.clone();
        m.solution[0] ^= 1;
        assert_eq!(m.seed::<Sha2>(), base.seed::<Sha2>());
    }

    #[test]
    fn continuity_messages_are_distinct_and_tagged() {
        let a = ContinuityStatement::continuity_message(5, &[9; 32]);
        let b = ContinuityStatement::medallion_message(&[9; 32]);
        assert!(a.starts_with(b"FSP1/continuity"));
        assert!(b.starts_with(b"FSP1/continuity"));
        assert_eq!(a.len(), b.len() + 8);
        let s = ContinuityStatement {
            by_continuity: [1; 64],
            by_medallion: [2; 64],
        };
        let bytes = s.to_bytes().unwrap();
        assert_eq!(bytes.len(), CONTINUITY_LEN);
        assert_eq!(ContinuityStatement::from_bytes(&bytes).unwrap(), s);
    }
}
