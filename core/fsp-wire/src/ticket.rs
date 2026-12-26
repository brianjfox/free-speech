//! Tickets (Appendix D.3 to D.6 and G.7).
//!
//! Everything here is arithmetic and hashing. Signatures are checked by the
//! caller, which knows which Ed25519 implementation it has: this crate is
//! also compiled into the payment program, where signature checks are done
//! by a built-in program and not by library code.

use crate::hash::{Digest, Sha256};
use crate::tags;

/// Length of a ticket on the wire.
pub const TICKET_LEN: usize = 256;

/// A ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    /// Address of the payment program.
    pub program: [u8; 32],
    /// Ed25519 public key of the sender, which identifies the deposit.
    pub creator: [u8; 32],
    /// Solana public key of the recipient.
    pub recipient: [u8; 32],
    /// Hash of the recipient's secret random value.
    pub rand_hash: [u8; 32],
    /// Random value chosen by the sender.
    pub nonce: [u8; 32],
    /// Amount a winning ticket pays, in base units of the token.
    pub face_value: u64,
    /// Win threshold. The ticket wins with probability
    /// `(win_prob + 1) / 2^64`.
    pub win_prob: u64,
    /// Slot at which the redeemable value begins to decline.
    pub decay_start: u64,
    /// Slot after which the ticket cannot be redeemed.
    pub expiry: u64,
    /// Ed25519 signature of the ticket hash under the creator's key.
    pub creator_sig: [u8; 64],
}

impl Ticket {
    /// Encodes the ticket.
    pub fn encode(&self) -> [u8; TICKET_LEN] {
        let mut out = [0u8; TICKET_LEN];
        out[0..32].copy_from_slice(&self.program);
        out[32..64].copy_from_slice(&self.creator);
        out[64..96].copy_from_slice(&self.recipient);
        out[96..128].copy_from_slice(&self.rand_hash);
        out[128..160].copy_from_slice(&self.nonce);
        out[160..168].copy_from_slice(&self.face_value.to_le_bytes());
        out[168..176].copy_from_slice(&self.win_prob.to_le_bytes());
        out[176..184].copy_from_slice(&self.decay_start.to_le_bytes());
        out[184..192].copy_from_slice(&self.expiry.to_le_bytes());
        out[192..256].copy_from_slice(&self.creator_sig);
        out
    }

    /// Decodes a ticket. Every 256-byte string is a ticket, so this cannot
    /// fail. Whether the ticket is acceptable is a separate question.
    pub fn decode(bytes: &[u8; TICKET_LEN]) -> Self {
        Self {
            program: array(&bytes[0..32]),
            creator: array(&bytes[32..64]),
            recipient: array(&bytes[64..96]),
            rand_hash: array(&bytes[96..128]),
            nonce: array(&bytes[128..160]),
            face_value: u64::from_le_bytes(array(&bytes[160..168])),
            win_prob: u64::from_le_bytes(array(&bytes[168..176])),
            decay_start: u64::from_le_bytes(array(&bytes[176..184])),
            expiry: u64::from_le_bytes(array(&bytes[184..192])),
            creator_sig: array(&bytes[192..256]),
        }
    }

    /// The ticket hash: what the creator signs and what names the receipt.
    ///
    /// The order of fields in the hash differs from their order on the
    /// wire. Both are as the whitepaper gives them.
    pub fn hash<H: Sha256>(&self) -> Digest {
        H::hashv(&[
            tags::TICKET,
            &self.program,
            &self.rand_hash,
            &self.recipient,
            &self.face_value.to_le_bytes(),
            &self.win_prob.to_le_bytes(),
            &self.nonce,
            &self.decay_start.to_le_bytes(),
            &self.expiry.to_le_bytes(),
        ])
    }

    /// Whether `rand` is the value the recipient committed to.
    pub fn opens<H: Sha256>(&self, rand: &[u8; 32]) -> bool {
        commitment::<H>(rand) == self.rand_hash
    }

    /// Whether the ticket wins, given the recipient's random value.
    ///
    /// Returns `false` if `rand` is not the committed value.
    pub fn wins<H: Sha256>(&self, rand: &[u8; 32]) -> bool {
        self.opens::<H>(rand) && wins::<H>(&self.hash::<H>(), rand, self.win_prob)
    }

    /// The ticket's expected value, rounded down.
    pub fn expected_value(&self) -> u64 {
        expected_value(self.face_value, self.win_prob)
    }
}

fn array<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    out
}

/// The commitment to a recipient's random value: `h(rand)`.
pub fn commitment<H: Sha256>(rand: &[u8; 32]) -> Digest {
    H::hashv(&[rand])
}

/// The win test of Appendix D.5.
///
/// The first eight bytes of `h(ticketHash || rand)` are read as an unsigned
/// big-endian integer, the protocol's one exception to little-endian
/// integers. The ticket wins if that integer is at most `win_prob`.
pub fn wins<H: Sha256>(ticket_hash: &Digest, rand: &[u8; 32], win_prob: u64) -> bool {
    let digest = H::hashv(&[ticket_hash, rand]);
    u64::from_be_bytes(array(&digest[..8])) <= win_prob
}

/// `face_value * (win_prob + 1) / 2^64`, rounded down.
pub fn expected_value(face_value: u64, win_prob: u64) -> u64 {
    // At most (2^64 - 1) * 2^64, which fits in 128 bits. The quotient is at
    // most face_value.
    ((face_value as u128 * (win_prob as u128 + 1)) >> 64) as u64
}

/// What a winning ticket pays at `slot`: the face value up to and including
/// `decay_start`, then half as much for each whole `interval` of slots
/// since.
///
/// Expiry is not considered here. `interval` is a protocol parameter whose
/// value is not yet fixed. An interval of zero is treated as no decay.
pub fn payout_at(face_value: u64, decay_start: u64, interval: u64, slot: u64) -> u64 {
    if slot <= decay_start || interval == 0 {
        return face_value;
    }
    let halvings = (slot - decay_start) / interval;
    if halvings >= 64 {
        0
    } else {
        face_value >> halvings
    }
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::hash::Sha2;

    fn sample() -> Ticket {
        let rand = [9u8; 32];
        Ticket {
            program: [1; 32],
            creator: [2; 32],
            recipient: [3; 32],
            rand_hash: commitment::<Sha2>(&rand),
            nonce: [4; 32],
            face_value: 0x0102_0304_0506_0708,
            win_prob: 0x1112_1314_1516_1718,
            decay_start: 1_000,
            expiry: 2_000,
            creator_sig: [5; 64],
        }
    }

    #[test]
    fn layout_is_256_bytes_in_wire_order() {
        let bytes = sample().encode();
        assert_eq!(bytes.len(), 256);
        assert!(bytes[0..32].iter().all(|&b| b == 1));
        assert!(bytes[32..64].iter().all(|&b| b == 2));
        assert!(bytes[64..96].iter().all(|&b| b == 3));
        assert!(bytes[128..160].iter().all(|&b| b == 4));
        assert_eq!(&bytes[160..168], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(bytes[168], 0x18);
        assert_eq!(&bytes[176..184], &1_000u64.to_le_bytes());
        assert_eq!(&bytes[184..192], &2_000u64.to_le_bytes());
        assert!(bytes[192..].iter().all(|&b| b == 5));
        assert_eq!(Ticket::decode(&bytes), sample());
    }

    #[test]
    fn every_hashed_field_changes_the_hash() {
        let base = sample();
        let h = base.hash::<Sha2>();
        let mut variants = [base; 8];
        variants[0].program[0] ^= 1;
        variants[1].rand_hash[0] ^= 1;
        variants[2].recipient[0] ^= 1;
        variants[3].face_value ^= 1;
        variants[4].win_prob ^= 1;
        variants[5].nonce[0] ^= 1;
        variants[6].decay_start ^= 1;
        variants[7].expiry ^= 1;
        for v in variants {
            assert_ne!(v.hash::<Sha2>(), h);
        }
        // The creator and the signature are not part of the hash.
        let mut v = base;
        v.creator[0] ^= 1;
        v.creator_sig[0] ^= 1;
        assert_eq!(v.hash::<Sha2>(), h);
    }

    #[test]
    fn win_test_extremes() {
        let mut t = sample();
        let rand = [9u8; 32];
        t.win_prob = u64::MAX;
        assert!(t.wins::<Sha2>(&rand));
        // A wrong random value never wins, whatever the threshold.
        assert!(!t.wins::<Sha2>(&[8u8; 32]));
        // With threshold 0 the ticket wins only if the eight bytes are all
        // zero, which this one's are not.
        t.win_prob = 0;
        assert!(!t.wins::<Sha2>(&rand));
    }

    #[test]
    fn win_test_reads_big_endian_at_the_boundary() {
        let t = sample();
        let rand = [9u8; 32];
        let digest = Sha2::hashv(&[&t.hash::<Sha2>(), &rand]);
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        let value = u64::from_be_bytes(first);
        assert!(wins::<Sha2>(&t.hash::<Sha2>(), &rand, value));
        if value > 0 {
            assert!(!wins::<Sha2>(&t.hash::<Sha2>(), &rand, value - 1));
        }
    }

    #[test]
    fn expected_value_arithmetic() {
        assert_eq!(expected_value(1_000, u64::MAX), 1_000);
        assert_eq!(expected_value(u64::MAX, u64::MAX), u64::MAX);
        assert_eq!(expected_value(1_000, 0), 0);
        // Threshold 2^63 - 1 is a probability of exactly one half.
        assert_eq!(expected_value(1_000, (1 << 63) - 1), 500);
        // Threshold 2^64 / 1000 - 1, rounded down, is just under 1 in 1000.
        assert_eq!(expected_value(1_000_000, u64::MAX / 1_000), 1_000);
    }

    #[test]
    fn payout_halves_per_interval() {
        assert_eq!(payout_at(1_000, 100, 10, 0), 1_000);
        assert_eq!(payout_at(1_000, 100, 10, 100), 1_000);
        assert_eq!(payout_at(1_000, 100, 10, 109), 1_000);
        assert_eq!(payout_at(1_000, 100, 10, 110), 500);
        assert_eq!(payout_at(1_000, 100, 10, 129), 250);
        assert_eq!(payout_at(1_000, 100, 10, 100 + 10 * 10), 0);
        assert_eq!(payout_at(u64::MAX, 0, 1, 63), 1);
        assert_eq!(payout_at(u64::MAX, 0, 1, 64), 0);
        assert_eq!(payout_at(u64::MAX, 0, 1, u64::MAX), 0);
        assert_eq!(payout_at(1_000, 100, 0, 5_000), 1_000);
    }
}
