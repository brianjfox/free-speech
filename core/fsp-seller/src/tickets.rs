//! The seller's side of tickets (Appendix D.4 and D.5).

use std::collections::HashMap;

use fsp_proto::crypto::keys::verify;
use fsp_proto::entropy::Entropy;
use fsp_wire::hash::Sha2;
use fsp_wire::message::COMMIT_MAX;
use fsp_wire::services::ServiceDescriptor;
use fsp_wire::ticket::{Ticket, commitment, wins};

/// Why a ticket was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketError {
    /// The ticket names a payment program the seller does not accept.
    Program,
    /// The ticket names someone else as recipient.
    Recipient,
    /// The ticket's commitment was not issued on this route, or has been
    /// used.
    Commitment,
    /// The face value is outside the range the seller accepts.
    FaceValue,
    /// The win threshold is below the seller's minimum.
    WinThreshold,
    /// Decay or expiry comes too soon.
    Validity,
    /// The creator's signature does not verify.
    Signature,
    /// The creator's deposit cannot back the ticket.
    Deposit,
}

/// The seller's view of deposits on Solana.
pub trait DepositView: Send {
    /// Whether the deposit of `creator` under `program` can back a ticket
    /// of this face value: the ticket fund covers it, the penalty escrow
    /// meets the seller's minimum, there are no outstanding claims, and no
    /// withdrawal is pending that would unlock before the seller could
    /// redeem.
    fn backs(&self, program: &[u8; 32], creator: &[u8; 32], face_value: u64) -> bool;
}

/// A deposit view that backs every ticket. For tests, and for a seller
/// that charges nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct AcceptAll;

impl DepositView for AcceptAll {
    fn backs(&self, _: &[u8; 32], _: &[u8; 32], _: u64) -> bool {
        true
    }
}

/// Outstanding commitments on one route: the random values the seller has
/// promised to reveal, by their hashes.
#[derive(Default)]
pub(crate) struct Commitments {
    outstanding: HashMap<[u8; 32], [u8; 32]>,
}

impl Commitments {
    /// Fewer than this many left means more should be sent.
    const LOW: usize = 8;

    /// Makes a batch of new commitments and returns their hashes.
    pub(crate) fn issue(&mut self, entropy: &mut dyn Entropy) -> Vec<[u8; 32]> {
        let mut batch = Vec::new();
        while batch.len() < COMMIT_MAX && self.outstanding.len() < 2 * COMMIT_MAX {
            let mut rand = [0u8; 32];
            entropy.fill(&mut rand);
            let hash = commitment::<Sha2>(&rand);
            self.outstanding.insert(hash, rand);
            batch.push(hash);
        }
        batch
    }

    pub(crate) fn running_low(&self) -> bool {
        self.outstanding.len() < Self::LOW
    }
}

/// A ticket that passed every check.
pub(crate) struct Accepted {
    pub(crate) expected_value: u64,
    /// The random value, if the ticket won.
    pub(crate) winning_rand: Option<[u8; 32]>,
}

/// Checks a ticket in the order of Appendix D.5 and, if it passes,
/// consumes its commitment.
pub(crate) fn accept(
    ticket: &Ticket,
    terms: &ServiceDescriptor,
    commitments: &mut Commitments,
    deposits: &dyn DepositView,
    slot: u64,
) -> Result<Accepted, TicketError> {
    // 1. The terms.
    if !terms.programs.contains(&ticket.program) {
        return Err(TicketError::Program);
    }
    if ticket.recipient != terms.recipient {
        return Err(TicketError::Recipient);
    }
    let Some(rand) = commitments.outstanding.get(&ticket.rand_hash).copied() else {
        return Err(TicketError::Commitment);
    };
    if ticket.face_value < terms.face_value_min || ticket.face_value > terms.face_value_max {
        return Err(TicketError::FaceValue);
    }
    if ticket.win_prob < terms.win_prob_min {
        return Err(TicketError::WinThreshold);
    }
    if ticket.decay_start < slot.saturating_add(terms.min_slots_to_decay)
        || ticket.expiry < slot.saturating_add(terms.min_slots_to_expiry)
        || ticket.expiry < ticket.decay_start
    {
        return Err(TicketError::Validity);
    }
    // 2. The signature.
    let hash = ticket.hash::<Sha2>();
    if !verify(&ticket.creator, &hash, &ticket.creator_sig) {
        return Err(TicketError::Signature);
    }
    // 3. The deposit.
    if !deposits.backs(&ticket.program, &ticket.creator, ticket.face_value) {
        return Err(TicketError::Deposit);
    }
    // The commitment is spent only by a ticket that passed everything, so
    // that a bad ticket cannot use up a good commitment.
    commitments.outstanding.remove(&ticket.rand_hash);
    // 4. The win test.
    let winning_rand = wins::<Sha2>(&hash, &rand, ticket.win_prob).then_some(rand);
    Ok(Accepted {
        expected_value: ticket.expected_value(),
        winning_rand,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fsp_proto::crypto::keys::{ed25519_public, sign};
    use fsp_proto::entropy::TestEntropy;

    struct Refuse;
    impl DepositView for Refuse {
        fn backs(&self, _: &[u8; 32], _: &[u8; 32], _: u64) -> bool {
            false
        }
    }

    fn terms() -> ServiceDescriptor {
        ServiceDescriptor {
            roles: fsp_wire::services::ROLE_RELAY,
            continuity_key: [1; 32],
            recipient: [2; 32],
            programs: vec![[3; 32]],
            mint: [4; 32],
            relay_price: 1,
            proxy_price: 1,
            face_value_min: 100,
            face_value_max: 10_000,
            win_prob_min: 1 << 50,
            min_slots_to_decay: 1_000,
            min_slots_to_expiry: 2_000,
            min_escrow: 0,
            credit_limit: 0,
            contact: None,
            whitelist: vec![],
            signature: [0; 64],
        }
    }

    const CREATOR: [u8; 32] = [9; 32];
    const NOW: u64 = 50_000;

    fn ticket(rand_hash: [u8; 32]) -> Ticket {
        let mut t = Ticket {
            program: [3; 32],
            creator: ed25519_public(&CREATOR),
            recipient: [2; 32],
            rand_hash,
            nonce: [7; 32],
            face_value: 1_000,
            win_prob: u64::MAX,
            decay_start: NOW + 1_000,
            expiry: NOW + 2_000,
            creator_sig: [0; 64],
        };
        resign(&mut t);
        t
    }

    fn resign(t: &mut Ticket) {
        t.creator_sig = sign(&CREATOR, &t.hash::<Sha2>());
    }

    fn setup() -> (Commitments, Vec<[u8; 32]>) {
        let mut c = Commitments::default();
        let batch = c.issue(&mut TestEntropy::new(b"tickets"));
        assert_eq!(batch.len(), COMMIT_MAX);
        (c, batch)
    }

    #[test]
    fn a_good_ticket_is_accepted_once() {
        let (mut c, batch) = setup();
        let t = ticket(batch[0]);
        let a = accept(&t, &terms(), &mut c, &AcceptAll, NOW).unwrap();
        assert_eq!(a.expected_value, 1_000);
        // The threshold is the maximum, so it must have won.
        let rand = a.winning_rand.unwrap();
        assert!(t.wins::<Sha2>(&rand));
        // The same ticket again: its commitment is spent.
        assert_eq!(
            accept(&t, &terms(), &mut c, &AcceptAll, NOW).err(),
            Some(TicketError::Commitment)
        );
    }

    #[test]
    fn a_losing_ticket_is_still_payment() {
        let (mut c, batch) = setup();
        let mut t = ticket(batch[0]);
        t.win_prob = 1 << 50; // about one in sixteen thousand
        resign(&mut t);
        let a = accept(&t, &terms(), &mut c, &AcceptAll, NOW).unwrap();
        assert_eq!(a.expected_value, t.expected_value());
        assert!(a.winning_rand.is_none());
    }

    #[test]
    fn each_term_is_enforced() {
        type Case = (fn(&mut Ticket), TicketError);
        let cases: [Case; 9] = [
            (|t| t.program = [0xAA; 32], TicketError::Program),
            (|t| t.recipient = [0xAA; 32], TicketError::Recipient),
            (|t| t.rand_hash = [0xAA; 32], TicketError::Commitment),
            (|t| t.face_value = 99, TicketError::FaceValue),
            (|t| t.face_value = 10_001, TicketError::FaceValue),
            (|t| t.win_prob = (1 << 50) - 1, TicketError::WinThreshold),
            (|t| t.decay_start = NOW + 999, TicketError::Validity),
            (|t| t.expiry = NOW + 1_999, TicketError::Validity),
            (
                |t| {
                    t.decay_start = NOW + 5_000;
                    t.expiry = NOW + 4_000
                },
                TicketError::Validity,
            ),
        ];
        for (i, (change, expected)) in cases.iter().enumerate() {
            let (mut c, batch) = setup();
            let mut t = ticket(batch[0]);
            change(&mut t);
            resign(&mut t);
            assert_eq!(
                accept(&t, &terms(), &mut c, &AcceptAll, NOW).err(),
                Some(*expected),
                "case {i}"
            );
        }
    }

    #[test]
    fn a_bad_signature_or_deposit_does_not_spend_the_commitment() {
        let (mut c, batch) = setup();
        let good = ticket(batch[0]);

        let mut forged = good;
        forged.face_value += 1; // signature no longer covers the fields
        assert_eq!(
            accept(&forged, &terms(), &mut c, &AcceptAll, NOW).err(),
            Some(TicketError::Signature)
        );
        let mut other_key = good;
        other_key.creator = ed25519_public(&[8; 32]);
        assert_eq!(
            accept(&other_key, &terms(), &mut c, &AcceptAll, NOW).err(),
            Some(TicketError::Signature)
        );
        assert_eq!(
            accept(&good, &terms(), &mut c, &Refuse, NOW).err(),
            Some(TicketError::Deposit)
        );
        assert!(accept(&good, &terms(), &mut c, &AcceptAll, NOW).is_ok());
    }

    #[test]
    fn commitments_are_bounded_and_refilled() {
        let mut c = Commitments::default();
        let mut e = TestEntropy::new(b"bounded");
        assert_eq!(c.issue(&mut e).len(), COMMIT_MAX);
        assert_eq!(c.issue(&mut e).len(), COMMIT_MAX);
        // A customer that never pays cannot make the seller hold more.
        assert_eq!(c.issue(&mut e).len(), 0);
        assert!(!c.running_low());
    }
}
