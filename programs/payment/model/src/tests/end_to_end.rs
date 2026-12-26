//! Whole stories, with every ticket signed for real and every win decided
//! by the real win test.

use fsp_wire::hash::Sha2;

use super::support::{Dalek, LAMPORTS, MINT, World, params};
use crate::error::Error;
use crate::instruction::{Outcome, WithdrawalRequest};
use crate::ledger::Ed25519Verifier;
use crate::params::Params;

/// A customer opens and funds a deposit, pays a seller with several
/// hundred tickets of which about one in eight wins, and takes the rest
/// back. The seller checks each ticket as Appendix D.5 says, redeems the
/// winners, and recovers its receipts' storage deposits.
#[test]
fn an_honest_customer_and_seller_from_opening_to_closing() {
    let mut w = World::new(Params {
        deposit_close: true,
        ..params()
    });
    let c = w.opened(1, 10_000, 2_000, 0);
    let s = w.seller(1);
    let face_value = 64;
    let one_in_eight = u64::MAX / 8;

    let mut winners = Vec::new();
    for _ in 0..400 {
        let slot = w.ledger.slot();
        let (ticket, rand) = w.ticket(&c, s.key, face_value, one_in_eight, slot + 50, slot + 100);
        // The seller's checks: the signature, then the deposit.
        assert!(Dalek.verify(&ticket.creator, &ticket.hash::<Sha2>(), &ticket.creator_sig));
        let deposit = w.deposit(&c);
        assert!(w.fund_of(&c) >= face_value && deposit.claims == 0 && deposit.pending.is_none());
        // The win test, and redemption of a winner before it decays.
        if ticket.wins::<Sha2>(&rand) {
            let r = w.redeem(&ticket, rand, s.wallet).unwrap();
            assert_eq!((r.paid, r.owed, r.slashed), (face_value, 0, false));
            winners.push(r.ticket_hash);
        } else {
            assert_eq!(w.redeem(&ticket, rand, s.wallet), Err(Error::NotAWinner));
        }
        w.advance(1);
    }
    // 400 tickets at one in eight: 50 expected. The count is fixed by the
    // fixed keys and nonces, and this only confirms it is plausible.
    let won = winners.len() as u64;
    assert!((30..=70).contains(&won), "{won} winners");
    assert_eq!(w.ledger.balance(&s.wallet), won * face_value);
    assert_eq!(w.fund_of(&c), 10_000 - won * face_value);
    assert_eq!(w.escrow_of(&c), 2_000);

    // The customer is done and takes everything back.
    let everything = WithdrawalRequest::Named {
        fund: u64::MAX,
        escrow: u64::MAX,
    };
    w.request(&c, c.owner, everything).unwrap();
    w.advance(100);
    assert_eq!(
        w.complete(&c, c.owner),
        Ok(Outcome::WithdrawalCompleted {
            fund_amount: 10_000 - won * face_value,
            escrow_amount: 2_000
        })
    );
    assert!(w.close_deposit(&c, c.owner).is_ok());
    // Every ticket has expired by now, and the seller closes its receipts.
    for hash in winners {
        assert!(w.close_receipt(&hash, s.key).is_ok());
    }

    assert!(w.ledger.deposits().is_empty() && w.ledger.receipts().is_empty());
    assert_eq!(w.ledger.balance(&c.wallet), 12_000 - won * face_value);
    assert_eq!(w.ledger.burned(&MINT), 0);
    assert_eq!(w.ledger.lamports(&s.key), LAMPORTS);
    assert_eq!(w.ledger.lamports(&c.owner), LAMPORTS);
}

/// An honest customer paying two sellers is slashed by bad luck, refills,
/// has its claim settled by the seller it owes, and continues
/// (Appendix D.7).
#[test]
fn a_customer_slashed_by_bad_luck_refills_and_continues() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 40, 500);
    let (first, second) = (w.seller(1), w.seller(2));
    let (ticket1, rand1) = w.winner(&c, first.key, 80);
    let (ticket2, rand2) = w.winner(&c, second.key, 80);

    assert_eq!(w.redeem(&ticket1, rand1, first.wallet).unwrap().paid, 80);
    let r = w.redeem(&ticket2, rand2, second.wallet).unwrap();
    assert_eq!((r.paid, r.owed, r.burned), (20, 60, 40));
    // Any seller looking at the deposit now declines its tickets.
    assert_eq!(w.deposit(&c).claims, 60);

    // The customer refills both accounts. The seller sees tokens arrive
    // and settles its own claim. No signature of the customer is needed.
    w.fund(&c, 300, 40);
    assert_eq!(
        w.settle(&r.ticket_hash),
        Ok(Outcome::ClaimSettled {
            paid: 60,
            still_owed: 0
        })
    );
    assert_eq!(w.ledger.balance(&second.wallet), 80);
    assert_eq!(w.deposit(&c).claims, 0);

    // The deposit is in good standing again, with the old escrow gone.
    let (ticket3, rand3) = w.winner(&c, first.key, 80);
    let r = w.redeem(&ticket3, rand3, first.wallet).unwrap();
    assert_eq!((r.paid, r.owed, r.slashed), (80, 0, false));
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (160, 40));
    assert_eq!(w.ledger.burned(&MINT), 40);
}
