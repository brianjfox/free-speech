//! Signed routing tables (Section 5.5 and Appendix G.9).

use alloc::vec::Vec;

use crate::WireError;
use crate::codec::{Reader, Wire};
use crate::hash::{Digest, Sha256};
use crate::tags;

/// One entry of a routing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableEntry {
    /// The listed Peddler's Market address.
    pub address: [u8; 32],
    /// The listed Peddler's Medallion key.
    pub key: [u8; 32],
}

/// A routing table signed by its owner and by every Peddler it lists.
///
/// Decoding checks the form only. Whether the signatures verify, the
/// entries are the right ones, and they are in order of distance from the
/// owner is for the caller, which has the keys and the ring arithmetic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTable {
    /// The owner's Medallion key.
    pub owner_key: [u8; 32],
    /// The owner's founding cycle.
    pub founding_cycle: u64,
    /// The cycle in which the table was issued.
    pub issue_cycle: u64,
    /// The entries, in order of distance from the owner.
    pub entries: Vec<TableEntry>,
    /// The owner's signature over [`SignedTable::signing_digest`].
    pub owner_signature: [u8; 64],
    /// One signature per entry over the same digest, in the same order.
    pub entry_signatures: Vec<[u8; 64]>,
}

impl SignedTable {
    fn write_unsigned(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let count = u8::try_from(self.entries.len()).map_err(|_| WireError::TooLong)?;
        out.extend_from_slice(&self.owner_key);
        out.extend_from_slice(&self.founding_cycle.to_le_bytes());
        out.extend_from_slice(&self.issue_cycle.to_le_bytes());
        out.push(count);
        for e in &self.entries {
            out.extend_from_slice(&e.address);
            out.extend_from_slice(&e.key);
        }
        Ok(())
    }

    /// What every signature covers: the tagged hash of the fields before
    /// the first signature.
    pub fn signing_digest<H: Sha256>(&self) -> Result<Digest, WireError> {
        let mut bytes = Vec::new();
        self.write_unsigned(&mut bytes)?;
        Ok(H::hashv(&[tags::TABLE, &bytes]))
    }
}

impl Wire for SignedTable {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if self.entry_signatures.len() != self.entries.len() {
            return Err(WireError::InvalidValue);
        }
        self.write_unsigned(out)?;
        out.extend_from_slice(&self.owner_signature);
        for s in &self.entry_signatures {
            out.extend_from_slice(s);
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let owner_key = r.array()?;
        let founding_cycle = r.u64()?;
        let issue_cycle = r.u64()?;
        let count = r.u8()? as usize;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(TableEntry {
                address: r.array()?,
                key: r.array()?,
            });
        }
        let owner_signature = r.array()?;
        let mut entry_signatures = Vec::with_capacity(count);
        for _ in 0..count {
            entry_signatures.push(r.array()?);
        }
        Ok(Self {
            owner_key,
            founding_cycle,
            issue_cycle,
            entries,
            owner_signature,
            entry_signatures,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: u8) -> SignedTable {
        SignedTable {
            owner_key: [1; 32],
            founding_cycle: 10,
            issue_cycle: 12,
            entries: (0..n)
                .map(|i| TableEntry {
                    address: [i; 32],
                    key: [i ^ 0xFF; 32],
                })
                .collect(),
            owner_signature: [7; 64],
            entry_signatures: (0..n).map(|i| [i; 64]).collect(),
        }
    }

    #[test]
    fn round_trips_at_several_sizes() {
        for n in [0u8, 1, 3, 255] {
            let t = sample(n);
            let bytes = t.to_bytes().unwrap();
            assert_eq!(
                bytes.len(),
                32 + 8 + 8 + 1 + 64 * n as usize + 64 + 64 * n as usize
            );
            assert_eq!(SignedTable::from_bytes(&bytes).unwrap(), t);
        }
    }

    #[test]
    fn signature_count_must_match_entries() {
        let mut t = sample(3);
        t.entry_signatures.pop();
        assert_eq!(t.to_bytes(), Err(WireError::InvalidValue));
        let bytes = sample(3).to_bytes().unwrap();
        assert_eq!(
            SignedTable::from_bytes(&bytes[..bytes.len() - 64]),
            Err(WireError::Truncated)
        );
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn digest_covers_entries_but_not_signatures() {
        use crate::hash::Sha2;
        let t = sample(3);
        let d = t.signing_digest::<Sha2>().unwrap();
        let mut u = t.clone();
        u.owner_signature = [0; 64];
        u.entry_signatures[1] = [0; 64];
        assert_eq!(u.signing_digest::<Sha2>().unwrap(), d);
        let mut u = t.clone();
        u.entries[2].key[0] ^= 1;
        assert_ne!(u.signing_digest::<Sha2>().unwrap(), d);
        let mut u = t;
        u.issue_cycle += 1;
        assert_ne!(u.signing_digest::<Sha2>().unwrap(), d);
    }
}
