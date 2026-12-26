//! Link descriptions (Appendix G.2).

use alloc::vec::Vec;

use crate::WireError;
use crate::codec::{Reader, Wire, put_var_bytes};
use crate::hash::{Digest, Sha256};
use crate::tags;

/// Longest ICE user name fragment or password, in bytes.
pub const ICE_CREDENTIAL_MAX: usize = 256;
/// Most candidates a description may carry.
pub const CANDIDATES_MAX: usize = 16;

/// How a candidate address was learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CandidateKind {
    /// An address of one of the node's own interfaces.
    Host = 0,
    /// The node's address as seen from outside its address translator.
    ServerReflexive = 1,
}

/// An address at which a node may be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// How the address was learned.
    pub kind: CandidateKind,
    /// The address. An IPv4 address is in IPv4-mapped IPv6 form.
    pub address: [u8; 16],
    /// UDP port.
    pub port: u16,
}

/// What one end of a link must learn about the other before a WebRTC
/// connection can form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkDescription {
    /// SHA-256 of the DTLS certificate.
    pub fingerprint: [u8; 32],
    /// ICE user name fragment.
    pub ufrag: Vec<u8>,
    /// ICE password.
    pub pwd: Vec<u8>,
    /// Every candidate. There is no incremental exchange.
    pub candidates: Vec<Candidate>,
}

impl Wire for LinkDescription {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if self.ufrag.len() > ICE_CREDENTIAL_MAX
            || self.pwd.len() > ICE_CREDENTIAL_MAX
            || self.candidates.len() > CANDIDATES_MAX
        {
            return Err(WireError::TooLong);
        }
        out.extend_from_slice(&self.fingerprint);
        put_var_bytes(out, &self.ufrag)?;
        put_var_bytes(out, &self.pwd)?;
        out.push(self.candidates.len() as u8);
        for c in &self.candidates {
            out.push(c.kind as u8);
            out.extend_from_slice(&c.address);
            out.extend_from_slice(&c.port.to_le_bytes());
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let fingerprint = r.array()?;
        let ufrag = r.var_bytes()?;
        let pwd = r.var_bytes()?;
        if ufrag.len() > ICE_CREDENTIAL_MAX || pwd.len() > ICE_CREDENTIAL_MAX {
            return Err(WireError::TooLong);
        }
        let count = r.u8()? as usize;
        if count > CANDIDATES_MAX {
            return Err(WireError::TooLong);
        }
        let mut candidates = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = match r.u8()? {
                0 => CandidateKind::Host,
                1 => CandidateKind::ServerReflexive,
                _ => return Err(WireError::InvalidValue),
            };
            candidates.push(Candidate {
                kind,
                address: r.array()?,
                port: r.u16()?,
            });
        }
        Ok(Self {
            fingerprint,
            ufrag: ufrag.to_vec(),
            pwd: pwd.to_vec(),
            candidates,
        })
    }
}

/// A link description bound to its signer, to one intended peer, and to an
/// expiry, so that it cannot be replayed to another peer or used late.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDescription {
    /// The description.
    pub description: LinkDescription,
    /// The signer's Medallion key.
    pub signer: [u8; 32],
    /// The Medallion key of the peer the description is meant for.
    pub peer: [u8; 32],
    /// Slot after which the description must not be used.
    pub expiry: u64,
    /// The signer's signature over [`SignedDescription::signing_digest`].
    pub signature: [u8; 64],
}

impl SignedDescription {
    fn write_unsigned(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.description.write(out)?;
        out.extend_from_slice(&self.signer);
        out.extend_from_slice(&self.peer);
        out.extend_from_slice(&self.expiry.to_le_bytes());
        Ok(())
    }

    /// What the signer signs: the tagged hash of the fields before the
    /// signature.
    pub fn signing_digest<H: Sha256>(&self) -> Result<Digest, WireError> {
        let mut bytes = Vec::new();
        self.write_unsigned(&mut bytes)?;
        Ok(H::hashv(&[tags::DESCRIPTION, &bytes]))
    }
}

impl Wire for SignedDescription {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.write_unsigned(out)?;
        out.extend_from_slice(&self.signature);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            description: LinkDescription::read(r)?,
            signer: r.array()?,
            peer: r.array()?,
            expiry: r.u64()?,
            signature: r.array()?,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample() -> SignedDescription {
        SignedDescription {
            description: LinkDescription {
                fingerprint: [1; 32],
                ufrag: b"abcd1234".to_vec(),
                pwd: b"0123456789abcdef0123456789abcdef".to_vec(),
                candidates: alloc::vec![
                    Candidate {
                        kind: CandidateKind::Host,
                        address: [2; 16],
                        port: 4000,
                    },
                    Candidate {
                        kind: CandidateKind::ServerReflexive,
                        address: [3; 16],
                        port: 4001,
                    },
                ],
            },
            signer: [4; 32],
            peer: [5; 32],
            expiry: 99,
            signature: [6; 64],
        }
    }

    #[test]
    fn round_trip() {
        let d = sample();
        let bytes = d.to_bytes().unwrap();
        assert_eq!(
            bytes.len(),
            32 + 2 + 8 + 2 + 32 + 1 + 2 * 19 + 32 + 32 + 8 + 64
        );
        assert_eq!(SignedDescription::from_bytes(&bytes).unwrap(), d);
    }

    #[test]
    fn rejects_unknown_candidate_kind_and_excess() {
        let d = sample();
        let mut bytes = d.description.to_bytes().unwrap();
        let first_kind = 32 + 2 + 8 + 2 + 32 + 1;
        bytes[first_kind] = 2;
        assert_eq!(
            LinkDescription::from_bytes(&bytes),
            Err(WireError::InvalidValue)
        );
        let mut d = d.description;
        d.candidates = alloc::vec![d.candidates[0]; CANDIDATES_MAX + 1];
        assert_eq!(d.to_bytes(), Err(WireError::TooLong));
        d.candidates.truncate(1);
        d.ufrag = alloc::vec![b'a'; ICE_CREDENTIAL_MAX + 1];
        assert_eq!(d.to_bytes(), Err(WireError::TooLong));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn digest_binds_peer_and_expiry() {
        use crate::hash::Sha2;
        let d = sample();
        let base = d.signing_digest::<Sha2>().unwrap();
        let mut e = d.clone();
        e.peer[0] ^= 1;
        assert_ne!(e.signing_digest::<Sha2>().unwrap(), base);
        let mut e = d.clone();
        e.expiry += 1;
        assert_ne!(e.signing_digest::<Sha2>().unwrap(), base);
        let mut e = d;
        e.signature = [0; 64];
        assert_eq!(e.signing_digest::<Sha2>().unwrap(), base);
    }
}
