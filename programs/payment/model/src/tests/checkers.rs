//! Tests of the checks themselves: each takes a sound ledger, breaks one
//! rule by hand, and confirms that the break is reported. Without these,
//! a check that could never fail would look the same as one that passed.

use super::support::{World, check_for, params};
use crate::instruction::{Instruction, Key, Outcome, TxInstruction, WithdrawalRequest};
use crate::invariants::{check_invariants, check_step};
use crate::ledger::Ledger;
use crate::params::Params;

/// A ledger with some of everything: a deposit in good standing with a
/// withdrawal pending, a slashed deposit with a claim, and receipts.
fn busy() -> World {
    let mut w = World::new(Params {
        deposit_close: true,
        ..params()
    });
    let (_, s, _) = w.slashed();
    let good = w.opened(2, 1_000, 500, 0);
    let (ticket, rand) = w.winner(&good, s.key, 100);
    w.redeem(&ticket, rand, s.wallet).unwrap();
    let some = WithdrawalRequest::Named {
        fund: 100,
        escrow: 100,
    };
    w.request(&good, good.owner, some).unwrap();
    w
}

fn broken(ledger: &Ledger, words: &str) {
    match check_invariants(ledger) {
        Ok(()) => panic!("nothing reported; expected: {words}"),
        Err(violation) => assert!(
            violation.0.contains(words),
            "reported {violation:?}; expected: {words}"
        ),
    }
}

#[test]
fn the_state_invariants_report_each_kind_of_break() {
    let w = busy();
    assert_eq!(check_invariants(&w.ledger), Ok(()));
    let creators: Vec<Key> = w.ledger.deposits().keys().copied().collect();
    let slashed = *w.ledger.deposits().values().find(|d| d.claims > 0).unwrap();
    let good = *w
        .ledger
        .deposits()
        .values()
        .find(|d| d.claims == 0)
        .unwrap();
    assert_eq!(creators.len(), 2);
    let wallet = *w
        .ledger
        .token_accounts()
        .iter()
        .find(|(_, a)| a.owner != slashed.address && a.owner != good.address && a.balance > 0)
        .unwrap()
        .0;

    // Tokens from nowhere.
    let mut l = w.ledger.clone();
    l.tokens.get_mut(&wallet).unwrap().balance += 1;
    broken(&l, "!= minted");

    // Tokens out of a fund with no redemption, settlement, or withdrawal.
    let mut l = w.ledger.clone();
    l.tokens.get_mut(&good.fund).unwrap().balance -= 5;
    l.tokens.get_mut(&wallet).unwrap().balance += 5;
    broken(&l, "fund received");

    // Tokens out of an escrow to a wallet.
    let mut l = w.ledger.clone();
    l.tokens.get_mut(&good.escrow).unwrap().balance -= 5;
    l.tokens.get_mut(&wallet).unwrap().balance += 5;
    broken(&l, "escrow received");

    // A burn that was not a slash.
    let mut l = w.ledger.clone();
    l.tokens.get_mut(&wallet).unwrap().balance -= 1;
    l.mints.get_mut(&good.mint).unwrap().burned += 1;
    broken(&l, "burned by slashes");

    // A claim total that disagrees with the receipts, either way.
    let mut l = w.ledger.clone();
    l.deposits.get_mut(&slashed.creator).unwrap().claims -= 1;
    broken(&l, "claims total");
    let mut l = w.ledger.clone();
    l.deposits.get_mut(&good.creator).unwrap().claims += 1;
    broken(&l, "claims total");

    // A debt erased from a receipt.
    let mut l = w.ledger.clone();
    for receipt in l.receipts.values_mut() {
        receipt.owed = 0;
    }
    l.deposits.get_mut(&slashed.creator).unwrap().claims = 0;
    broken(&l, "is unpaid");

    // A receipt with a debt, closed.
    let mut l = w.ledger.clone();
    l.receipts.retain(|_, r| r.owed == 0);
    l.deposits.get_mut(&slashed.creator).unwrap().claims = 0;
    broken(&l, "is unpaid");

    // A ticket redeemed twice.
    let mut l = w.ledger.clone();
    l.audit.tickets.values_mut().next().unwrap().redemptions = 2;
    broken(&l, "redeemed 2 times");

    // More paid on a ticket than its payout.
    let mut l = w.ledger.clone();
    l.audit
        .tickets
        .values_mut()
        .next()
        .unwrap()
        .paid_by_settlement = u64::MAX;
    broken(&l, "more than its payout");

    // A withdrawal that unlocks early.
    let mut l = w.ledger.clone();
    let pending = l.deposits.get_mut(&good.creator).unwrap();
    pending.pending.as_mut().unwrap().unlock_slot -= 1;
    broken(&l, "unlocks at");

    // A fund that is not the deposit's.
    let mut l = w.ledger.clone();
    l.deposits.get_mut(&good.creator).unwrap().fund = slashed.fund;
    broken(&l, "derived addresses");

    // A deposit removed with its token accounts left behind.
    let mut l = w.ledger.clone();
    l.deposits.remove(&good.creator);
    broken(&l, "belongs to no open deposit");

    // Lamports from nowhere.
    let mut l = w.ledger.clone();
    *l.lamports.values_mut().next().unwrap() += 1;
    broken(&l, "lamports");
}

/// Applies `instruction` to `tampered`, which must accept it, and reports
/// what the step rules say when the result is compared with `original`.
fn step(
    original: &Ledger,
    mut tampered: Ledger,
    signers: &[Key],
    consulted: Option<&TxInstruction>,
    instruction: Instruction,
) -> String {
    let signers = signers.iter().copied().collect();
    let outcome = tampered
        .apply(&signers, consulted, &instruction)
        .expect("the tampered ledger accepts the instruction");
    match check_step(
        original,
        &tampered,
        &signers,
        &TxInstruction::Payment(instruction),
        &outcome,
    ) {
        Ok(()) => String::from("nothing reported"),
        Err(violation) => violation.0,
    }
}

#[test]
fn the_step_rules_report_each_kind_of_break() {
    let mut w = busy();
    let slashed = *w.ledger.deposits().values().find(|d| d.claims > 0).unwrap();
    let good = *w
        .ledger
        .deposits()
        .values()
        .find(|d| d.claims == 0)
        .unwrap();
    let customers = [(1u8, slashed), (2u8, good)];
    let customer = |n: u8| super::support::Customer {
        secret: [n + 1; 32],
        creator: customers[usize::from(n) - 1].1.creator,
        owner: customers[usize::from(n) - 1].1.owner,
        wallet: super::support::key(0xC1, n),
    };
    let (bad, ok) = (customer(1), customer(2));
    let seller = super::support::Seller {
        key: super::support::key(0xD0, 1),
        wallet: super::support::key(0xD1, 1),
    };
    let owed_hash = *w
        .ledger
        .receipts()
        .iter()
        .find(|(_, r)| r.owed > 0)
        .unwrap()
        .0;

    // A withdrawal completed before its unlock slot.
    let complete = Instruction::CompleteWithdrawal(w.complete_instruction(&ok, ok.wallet));
    let mut l = w.ledger.clone();
    let pending = l.deposits.get_mut(&ok.creator).unwrap();
    pending.pending.as_mut().unwrap().unlock_slot = 0;
    let said = step(&w.ledger, l, &[ok.owner], None, complete.clone());
    assert!(said.contains("before its unlock slot"), "{said}");

    // A withdrawal completed by the ticket key.
    w.advance(100);
    let mut l = w.ledger.clone();
    l.deposits.get_mut(&ok.creator).unwrap().owner = ok.creator;
    let said = step(&w.ledger, l, &[ok.creator], None, complete.clone());
    assert!(said.contains("without the owner key"), "{said}");
    // The same step, untampered, is sound.
    let said = step(&w.ledger, w.ledger.clone(), &[ok.owner], None, complete);
    assert_eq!(said, "nothing reported");

    // A withdrawal completed, and a deposit closed, with a claim
    // outstanding.
    let all = WithdrawalRequest::Named { fund: 1, escrow: 1 };
    w.request(&bad, bad.owner, all).unwrap();
    w.advance(100);
    let complete = Instruction::CompleteWithdrawal(w.complete_instruction(&bad, bad.wallet));
    let mut l = w.ledger.clone();
    l.deposits.get_mut(&bad.creator).unwrap().claims = 0;
    let said = step(&w.ledger, l.clone(), &[bad.owner], None, complete);
    assert!(said.contains("with claims outstanding"), "{said}");
    l.deposits.get_mut(&bad.creator).unwrap().pending = None;
    let close = Instruction::CloseDeposit(crate::instruction::CloseDeposit {
        creator: bad.creator,
        deposit: slashed.address,
        rent_to: bad.owner,
    });
    let said = step(&w.ledger, l, &[bad.owner], None, close);
    assert!(said.contains("with claims outstanding"), "{said}");

    // A receipt closed with an amount owed.
    let close = Instruction::CloseReceipt(w.close_receipt_instruction(&owed_hash));
    w.advance(5_000);
    let mut l = w.ledger.clone();
    l.receipts.get_mut(&owed_hash).unwrap().owed = 0;
    let said = step(&w.ledger, l, &[seller.key], None, close);
    assert!(said.contains("still owed"), "{said}");

    // A claim settled to an account other than the recorded one.
    w.fund(&bad, 10, 0);
    let mut settle = w.settle_instruction(&owed_hash);
    settle.payout_account = bad.wallet;
    let mut l = w.ledger.clone();
    l.receipts.get_mut(&owed_hash).unwrap().payout_account = bad.wallet;
    let said = step(&w.ledger, l, &[], None, Instruction::SettleClaim(settle));
    assert!(said.contains("token balances changed"), "{said}");

    // A ticket redeemed a second time, its receipt having been removed.
    let (ticket, rand) = w.winner(&ok, seller.key, 10);
    let redeem = Instruction::Redeem(w.redeem_instruction(&ticket, rand, seller.wallet));
    let check = TxInstruction::SignatureCheck(check_for(&ticket));
    w.redeem(&ticket, rand, seller.wallet).unwrap();
    let mut l = w.ledger.clone();
    l.receipts.remove(&ticket.hash::<fsp_wire::hash::Sha2>());
    let said = step(&w.ledger, l, &[seller.key], Some(&check), redeem);
    assert!(said.contains("a second time"), "{said}");

    // A ticket redeemed without the recipient's signature, and a slash
    // whose proceeds reach a seller instead of being burned.
    let (ticket, rand) = w.winner(&ok, seller.key, 100_000);
    let redeem = w.redeem_instruction(&ticket, rand, seller.wallet);
    let before = w.ledger.clone();
    let mut after = before.clone();
    let signers = [seller.key].into();
    let redeemed = after.redeem(&signers, Some(&check_for_tx(&ticket)), &redeem);
    let outcome = Outcome::Redeemed(redeemed.unwrap());
    let instruction = TxInstruction::Payment(Instruction::Redeem(redeem));
    assert_eq!(
        check_step(&before, &after, &signers, &instruction, &outcome),
        Ok(())
    );
    let nobody = [].into();
    let said = check_step(&before, &after, &nobody, &instruction, &outcome).unwrap_err();
    assert!(said.0.contains("without the recipient's signature"));
    let burned = after.burned(&good.mint) - before.burned(&good.mint);
    assert!(burned > 0);
    after.mints.get_mut(&good.mint).unwrap().burned -= burned;
    after.tokens.get_mut(&seller.wallet).unwrap().balance += burned;
    assert!(check_invariants(&after).is_err());
    let said = check_step(&before, &after, &signers, &instruction, &outcome).unwrap_err();
    assert!(said.0.contains("token balances changed"), "{said:?}");
}

fn check_for_tx(ticket: &fsp_wire::ticket::Ticket) -> TxInstruction {
    TxInstruction::SignatureCheck(check_for(ticket))
}
