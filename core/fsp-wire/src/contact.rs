//! Contact records (Appendix G.2).

use crate::WireError;
use crate::hash::{Digest, Sha256};
use crate::tags;

/// Length of a contact record.
pub const CONTACT_LEN: usize = 171;
/// Length of the part of a contact record that is signed.
pub const CONTACT_SIGNED_LEN: usize = CONTACT_LEN - 64;
/// The contact record version this implementation understands.
pub const CONTACT_VERSION: u8 = 1;

/// What a node needs in order to connect to a directly reachable Peddler
/// with no prior exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactRecord {
    /// The Peddler's continuity key.
    pub continuity_key: [u8; 32],
    /// Public IP address. An IPv4 address is in IPv4-mapped IPv6 form.
    pub address: [u8; 16],
    /// UDP port.
    pub port: u16,
    /// SHA-256 of the standing DTLS certificate used on this port.
    pub fingerprint: [u8; 32],
    /// Random value from which connectivity-check credentials are derived.
    pub knock: [u8; 16],
    /// Slot at which the record was made.
    pub issued: u64,
    /// Signature by the continuity key over [`ContactRecord::signing_digest`].
    pub signature: [u8; 64],
}

impl ContactRecord {
    /// Encodes the record.
    pub fn encode(&self) -> [u8; CONTACT_LEN] {
        let mut out = [0u8; CONTACT_LEN];
        out[0] = CONTACT_VERSION;
        out[1..33].copy_from_slice(&self.continuity_key);
        out[33..49].copy_from_slice(&self.address);
        out[49..51].copy_from_slice(&self.port.to_le_bytes());
        out[51..83].copy_from_slice(&self.fingerprint);
        out[83..99].copy_from_slice(&self.knock);
        out[99..107].copy_from_slice(&self.issued.to_le_bytes());
        out[107..171].copy_from_slice(&self.signature);
        out
    }

    /// Decodes a record. Fails only on an unknown version. The signature is
    /// not checked here.
    pub fn decode(bytes: &[u8; CONTACT_LEN]) -> Result<Self, WireError> {
        if bytes[0] != CONTACT_VERSION {
            return Err(WireError::UnsupportedVersion(bytes[0]));
        }
        let mut record = Self {
            continuity_key: [0; 32],
            address: [0; 16],
            port: u16::from_le_bytes([bytes[49], bytes[50]]),
            fingerprint: [0; 32],
            knock: [0; 16],
            issued: 0,
            signature: [0; 64],
        };
        record.continuity_key.copy_from_slice(&bytes[1..33]);
        record.address.copy_from_slice(&bytes[33..49]);
        record.fingerprint.copy_from_slice(&bytes[51..83]);
        record.knock.copy_from_slice(&bytes[83..99]);
        let mut issued = [0u8; 8];
        issued.copy_from_slice(&bytes[99..107]);
        record.issued = u64::from_le_bytes(issued);
        record.signature.copy_from_slice(&bytes[107..171]);
        Ok(record)
    }

    /// What the continuity key signs: the tagged hash of every field before
    /// the signature, version included.
    pub fn signing_digest<H: Sha256>(&self) -> Digest {
        let bytes = self.encode();
        H::hashv(&[tags::CONTACT, &bytes[..CONTACT_SIGNED_LEN]])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ContactRecord {
        ContactRecord {
            continuity_key: [1; 32],
            address: [2; 16],
            port: 0x1234,
            fingerprint: [3; 32],
            knock: [4; 16],
            issued: 0x0102_0304_0506_0708,
            signature: [5; 64],
        }
    }

    #[test]
    fn layout() {
        assert_eq!(CONTACT_LEN, 1 + 32 + 16 + 2 + 32 + 16 + 8 + 64);
        assert_eq!(CONTACT_SIGNED_LEN, 107);
        let bytes = sample().encode();
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1], 1);
        assert_eq!(bytes[33], 2);
        assert_eq!(&bytes[49..51], &[0x34, 0x12]);
        assert_eq!(bytes[51], 3);
        assert_eq!(bytes[83], 4);
        assert_eq!(&bytes[99..107], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(bytes[107], 5);
        assert_eq!(ContactRecord::decode(&bytes).unwrap(), sample());
    }

    #[test]
    fn unknown_version_is_refused() {
        let mut bytes = sample().encode();
        bytes[0] = 2;
        assert_eq!(
            ContactRecord::decode(&bytes),
            Err(WireError::UnsupportedVersion(2))
        );
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn signature_is_not_part_of_what_is_signed() {
        use crate::hash::Sha2;
        let a = sample();
        let mut b = a;
        b.signature = [9; 64];
        assert_eq!(a.signing_digest::<Sha2>(), b.signing_digest::<Sha2>());
        b.port ^= 1;
        assert_ne!(a.signing_digest::<Sha2>(), b.signing_digest::<Sha2>());
    }
}
