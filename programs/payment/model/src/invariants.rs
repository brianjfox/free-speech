//! The invariants of Section 6 of the build plan, as checks.
//!
//! Some of the plan's invariants are statements about a state ("a
//! deposit's total of outstanding claims equals the sum of the amounts
//! owed on its receipts"). [`check_invariants`] tests those on a ledger.
//! Others are statements about a change ("no withdrawal completes before
//! its unlock slot"). [`check_step`] tests those on the ledgers before and
//! after one instruction. It is written from the rules and not from the
//! ledger's code, and it states for each instruction everything that may
//! change, so that anything else changing is a violation.
//!
//! Tests call both after every step, and the fuzzer of P-2.2 is meant to
//! do the same.

use std::collections::BTreeMap;

use crate::instruction::{
    Instruction, Key, Outcome, Signers, TxInstruction, deposit_address, escrow_address,
    fund_address, receipt_address,
};
use crate::ledger::{Holder, Ledger};
use crate::params::{ReceiptCloser, SecondRequest};

/// An invariant that does not hold, in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation(pub String);

fn require(holds: bool, what: impl FnOnce() -> String) -> Result<(), Violation> {
    if holds {
        Ok(())
    } else {
        Err(Violation(what()))
    }
}

fn short(key: &Key) -> String {
    key[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Checks every invariant that can be read from one state.
///
/// 1. Conservation of tokens: for each mint, the balances of all token
///    accounts plus the amount burned equal the amount minted.
/// 2. For each deposit, every token that entered the ticket fund is still
///    there or left by a redemption, a settlement, or a completed
///    withdrawal; every token that entered the penalty escrow is still
///    there or left by a burn or a completed withdrawal; and nothing left
///    either in any other way. Together these are the plan's "the sum paid
///    to sellers plus the sum burned plus the sum withdrawn plus the
///    balances held equals the sum deposited".
/// 3. Every token ever burned was burned from a penalty escrow.
/// 4. A deposit's total of outstanding claims equals the sum of the
///    amounts owed on its receipts, and nothing is owed on a receipt
///    whose deposit is closed.
/// 5. No ticket has been redeemed more than once. The total paid on it,
///    at redemption and by settlement, is at most its payout as computed
///    at redemption, which is at most its face value. What its receipt
///    says is owed is exactly the difference, and a ticket whose receipt
///    is gone was paid in full.
/// 6. A pending withdrawal unlocks no sooner than the withdrawal delay
///    after it was requested.
/// 7. Every deposit's record, fund, and escrow are at their derived
///    addresses, hold the deposit's mint, and are controlled by the
///    record; every receipt is at its derived address; and no fund or
///    escrow exists without its deposit.
/// 8. Conservation of lamports: balances plus storage deposits held equal
///    the lamports issued.
pub fn check_invariants(ledger: &Ledger) -> Result<(), Violation> {
    let program = ledger.program_id();

    // 1. Conservation of tokens.
    let mut held: BTreeMap<Key, u128> = BTreeMap::new();
    for account in ledger.token_accounts().values() {
        require(ledger.mints().contains_key(&account.mint), || {
            "a token account names a mint that does not exist".into()
        })?;
        *held.entry(account.mint).or_default() += u128::from(account.balance);
    }
    for (address, mint) in ledger.mints() {
        let balances = held.get(address).copied().unwrap_or(0);
        require(
            balances + u128::from(mint.burned) == u128::from(mint.minted),
            || {
                format!(
                    "mint {}: balances {balances} + burned {} != minted {}",
                    short(address),
                    mint.burned,
                    mint.minted
                )
            },
        )?;
    }

    // 2. Where each deposit's tokens went.
    for (address, totals) in &ledger.audit().deposits {
        let fund = fund_address(program, address);
        let escrow = escrow_address(program, address);
        let fund_out =
            totals.paid_at_redemption + totals.paid_by_settlement + totals.fund_withdrawn;
        require(
            totals.fund_in == u128::from(ledger.balance(&fund)) + fund_out,
            || {
                format!(
                    "deposit {}: fund received {} but holds {} and paid out {fund_out}",
                    short(address),
                    totals.fund_in,
                    ledger.balance(&fund)
                )
            },
        )?;
        let escrow_out = totals.burned + totals.escrow_withdrawn;
        require(
            totals.escrow_in == u128::from(ledger.balance(&escrow)) + escrow_out,
            || {
                format!(
                    "deposit {}: escrow received {} but holds {} and gave up {escrow_out}",
                    short(address),
                    totals.escrow_in,
                    ledger.balance(&escrow)
                )
            },
        )?;
        require(totals.irregular == 0, || {
            format!(
                "deposit {}: {} tokens left by a route the rules do not allow",
                short(address),
                totals.irregular
            )
        })?;
    }

    // 3. Burns come only from escrows.
    let burned_everywhere: u128 = ledger.mints().values().map(|m| u128::from(m.burned)).sum();
    let burned_by_slashes: u128 = ledger.audit().deposits.values().map(|t| t.burned).sum();
    require(burned_everywhere == burned_by_slashes, || {
        format!("{burned_everywhere} burned in all but {burned_by_slashes} burned by slashes")
    })?;

    // 4. Claims.
    let mut owed: BTreeMap<Key, u128> = BTreeMap::new();
    for receipt in ledger.receipts().values() {
        *owed.entry(receipt.creator).or_default() += u128::from(receipt.owed);
    }
    for (creator, deposit) in ledger.deposits() {
        let sum = owed.remove(creator).unwrap_or(0);
        require(u128::from(deposit.claims) == sum, || {
            format!(
                "deposit of {}: claims total {} but receipts owe {sum}",
                short(creator),
                deposit.claims
            )
        })?;
    }
    for (creator, sum) in owed {
        require(sum == 0, || {
            format!(
                "receipts owe {sum} against the closed deposit of {}",
                short(&creator)
            )
        })?;
    }

    // 5. Tickets.
    for (hash, history) in &ledger.audit().tickets {
        require(history.redemptions == 1, || {
            format!(
                "ticket {} redeemed {} times",
                short(hash),
                history.redemptions
            )
        })?;
        let paid = u128::from(history.paid_at_redemption) + u128::from(history.paid_by_settlement);
        require(paid <= u128::from(history.payout), || {
            format!(
                "ticket {}: paid {paid}, more than its payout {}",
                short(hash),
                history.payout
            )
        })?;
        require(history.payout <= history.face_value, || {
            format!("ticket {}: payout above face value", short(hash))
        })?;
        let unpaid = u128::from(history.payout) - paid;
        let recorded = ledger.receipt(hash).map_or(0, |r| u128::from(r.owed));
        require(recorded == unpaid, || {
            format!(
                "ticket {}: receipt owes {recorded} but {unpaid} is unpaid",
                short(hash)
            )
        })?;
    }
    for hash in ledger.receipts().keys() {
        require(ledger.audit().tickets.contains_key(hash), || {
            format!("receipt {} has no redemption behind it", short(hash))
        })?;
    }

    // 6. Pending withdrawals.
    for (creator, deposit) in ledger.deposits() {
        if let Some(pending) = deposit.pending {
            let earliest = pending
                .requested_slot
                .checked_add(ledger.params().withdrawal_delay);
            require(
                earliest == Some(pending.unlock_slot) && pending.requested_slot <= ledger.slot(),
                || {
                    format!(
                        "deposit of {}: withdrawal requested at {} unlocks at {}",
                        short(creator),
                        pending.requested_slot,
                        pending.unlock_slot
                    )
                },
            )?;
        }
    }

    // 7. Addresses and control.
    for (creator, deposit) in ledger.deposits() {
        let address = deposit_address(program, creator);
        let well_placed = deposit.creator == *creator
            && deposit.address == address
            && deposit.fund == fund_address(program, &address)
            && deposit.escrow == escrow_address(program, &address);
        require(well_placed, || {
            format!(
                "deposit of {} is not at its derived addresses",
                short(creator)
            )
        })?;
        for (at, holder) in [
            (deposit.fund, Holder::Fund(address)),
            (deposit.escrow, Holder::Escrow(address)),
        ] {
            let sound = ledger.token_accounts().get(&at).is_some_and(|account| {
                account.holder == holder && account.owner == address && account.mint == deposit.mint
            });
            require(sound, || {
                format!(
                    "deposit of {}: a token account is missing or not the deposit's",
                    short(creator)
                )
            })?;
        }
    }
    let open: BTreeMap<Key, Key> = ledger
        .deposits()
        .values()
        .map(|d| (d.address, d.creator))
        .collect();
    for (at, account) in ledger.token_accounts() {
        if let Holder::Fund(deposit) | Holder::Escrow(deposit) = account.holder {
            require(open.contains_key(&deposit), || {
                format!("token account {} belongs to no open deposit", short(at))
            })?;
        }
    }
    for (hash, receipt) in ledger.receipts() {
        require(receipt.address == receipt_address(program, hash), || {
            format!("receipt {} is not at its derived address", short(hash))
        })?;
    }

    // 8. Conservation of lamports.
    let loose: u128 = ledger
        .lamport_balances()
        .values()
        .map(|&l| u128::from(l))
        .sum();
    let in_deposits: u128 = ledger.deposits().values().map(|d| u128::from(d.rent)).sum();
    let in_receipts: u128 = ledger.receipts().values().map(|r| u128::from(r.rent)).sum();
    require(
        loose + in_deposits + in_receipts == ledger.audit().lamports_issued,
        || {
            format!(
                "lamports: {loose} loose + {in_deposits} + {in_receipts} held != {} issued",
                ledger.audit().lamports_issued
            )
        },
    )
}

/// Signed change of every token balance between two ledgers, leaving out
/// those that did not change. An account that does not exist counts as
/// holding zero.
fn token_changes(before: &Ledger, after: &Ledger) -> BTreeMap<Key, i128> {
    let mut changes = BTreeMap::new();
    for at in before
        .token_accounts()
        .keys()
        .chain(after.token_accounts().keys())
    {
        let change = i128::from(after.balance(at)) - i128::from(before.balance(at));
        if change != 0 {
            changes.insert(*at, change);
        }
    }
    changes
}

fn lamport_changes(before: &Ledger, after: &Ledger) -> BTreeMap<Key, i128> {
    let mut changes = BTreeMap::new();
    for key in before
        .lamport_balances()
        .keys()
        .chain(after.lamport_balances().keys())
    {
        let change = i128::from(after.lamports(key)) - i128::from(before.lamports(key));
        if change != 0 {
            changes.insert(*key, change);
        }
    }
    changes
}

fn burn_changes(before: &Ledger, after: &Ledger) -> BTreeMap<Key, i128> {
    let mut changes = BTreeMap::new();
    for mint in after.mints().keys() {
        let change = i128::from(after.burned(mint)) - i128::from(before.burned(mint));
        if change != 0 {
            changes.insert(*mint, change);
        }
    }
    changes
}

/// Builds a map of expected changes, adding up entries for the same key
/// and dropping those that come to zero.
fn expected(entries: &[(Key, i128)]) -> BTreeMap<Key, i128> {
    let mut map: BTreeMap<Key, i128> = BTreeMap::new();
    for (key, change) in entries {
        *map.entry(*key).or_default() += change;
    }
    map.retain(|_, change| *change != 0);
    map
}

/// Checks one successful instruction against the rules, given the ledger
/// before it and after it and the keys that signed the transaction.
///
/// For every instruction this confirms the signatures the rules require,
/// the conditions under which it may succeed, and the exact set of token
/// balances, lamport balances, burns, deposits, and receipts that changed.
/// In particular:
///
/// - Tokens leave a ticket fund only by a redemption, a settlement, or a
///   completed withdrawal, and leave a penalty escrow only by a burn of
///   all of it or a completed withdrawal.
/// - Nothing an escrow loses at redemption reaches any token account.
/// - No withdrawal completes before its unlock slot or with a claim
///   outstanding, and no deposit closes with a claim outstanding.
/// - No ticket is redeemed that was ever redeemed before, whether or not
///   its receipt still exists.
/// - A replaced withdrawal request never unlocks sooner than the one it
///   replaces.
/// - No balance of an account outside the program falls except by its
///   owner's signature, and lamports move only as storage deposits: from a
///   signing payer when an account is created, to a receipt's payer or a
///   deposit's owner when one is closed.
///
/// An instruction that fails must leave the ledger unchanged. That is for
/// the caller to check by comparing the two ledgers, since this function
/// is given only instructions that succeeded.
pub fn check_step(
    before: &Ledger,
    after: &Ledger,
    signers: &Signers,
    instruction: &TxInstruction,
    outcome: &Outcome,
) -> Result<(), Violation> {
    require(before.slot() == after.slot(), || {
        "an instruction changed the slot".into()
    })?;
    require(before.mints().len() == after.mints().len(), || {
        "an instruction created or removed a mint".into()
    })?;
    let tokens = token_changes(before, after);
    let lamports = lamport_changes(before, after);
    let burns = burn_changes(before, after);
    let slot = before.slot();
    let params = before.params();

    // What may change is stated per instruction below. These are filled
    // in and compared at the end.
    let mut tokens_expected: BTreeMap<Key, i128> = BTreeMap::new();
    let mut lamports_expected: BTreeMap<Key, i128> = BTreeMap::new();
    let mut burns_expected: BTreeMap<Key, i128> = BTreeMap::new();
    // Creator keys of deposits, and hashes of receipts, allowed to differ.
    let mut deposit_touched: Option<Key> = None;
    let mut receipt_touched: Option<[u8; 32]> = None;

    match instruction {
        TxInstruction::SignatureCheck(_) | TxInstruction::Other { .. } => {
            require(*outcome == Outcome::Outside, || {
                "an outside instruction reported a program outcome".into()
            })?;
        }
        TxInstruction::TokenTransfer { from, to, amount } => {
            let source = before.token_accounts().get(from);
            require(
                source.is_some_and(|s| s.holder == Holder::Wallet && signers.contains(&s.owner)),
                || "a token transfer left an account without its owner's signature".into(),
            )?;
            tokens_expected =
                expected(&[(*from, -i128::from(*amount)), (*to, i128::from(*amount))]);
        }
        TxInstruction::Payment(Instruction::OpenDeposit(a)) => {
            require(
                signers.contains(&a.creator)
                    && signers.contains(&a.owner)
                    && signers.contains(&a.payer),
                || "a deposit was opened without the creator, owner, and payer signing".into(),
            )?;
            require(before.deposit(&a.creator).is_none(), || {
                "a deposit was opened over an existing one".into()
            })?;
            let opened = after.deposit(&a.creator);
            require(
                opened.is_some_and(|d| {
                    d.owner == a.owner && d.mint == a.mint && d.claims == 0 && d.pending.is_none()
                }),
                || "an opened deposit is not as the instruction described".into(),
            )?;
            let rent = opened.map_or(0, |d| d.rent);
            lamports_expected = expected(&[(a.payer, -i128::from(rent))]);
            deposit_touched = Some(a.creator);
        }
        TxInstruction::Payment(Instruction::CloseDeposit(a)) => {
            let deposit = before
                .deposit(&a.creator)
                .ok_or_else(|| Violation("a deposit that did not exist was closed".into()))?;
            require(signers.contains(&deposit.owner), || {
                "a deposit was closed without the owner key".into()
            })?;
            require(deposit.claims == 0, || {
                "a deposit was closed with claims outstanding".into()
            })?;
            require(
                before.balance(&deposit.fund) == 0
                    && before.balance(&deposit.escrow) == 0
                    && deposit.pending.is_none(),
                || "a deposit was closed while not empty".into(),
            )?;
            require(after.deposit(&a.creator).is_none(), || {
                "a closed deposit still exists".into()
            })?;
            lamports_expected = expected(&[(deposit.owner, i128::from(deposit.rent))]);
            deposit_touched = Some(a.creator);
        }
        TxInstruction::Payment(Instruction::RequestWithdrawal(a)) => {
            let deposit = before
                .deposit(&a.creator)
                .ok_or_else(|| Violation("a withdrawal was requested from no deposit".into()))?;
            require(signers.contains(&deposit.owner), || {
                "a withdrawal was requested without the owner key".into()
            })?;
            let pending = after.deposit(&a.creator).and_then(|d| d.pending);
            let earliest = slot.checked_add(params.withdrawal_delay);
            require(
                pending
                    .is_some_and(|p| Some(p.unlock_slot) == earliest && p.requested_slot == slot),
                || "a withdrawal request does not unlock one full delay from now".into(),
            )?;
            if let (Some(old), Some(new)) = (deposit.pending, pending) {
                require(
                    params.second_request == SecondRequest::ReplacesAndRestarts
                        && new.unlock_slot >= old.unlock_slot,
                    || "a second request shortened the wait or was not allowed".into(),
                )?;
            }
            deposit_touched = Some(a.creator);
        }
        TxInstruction::Payment(Instruction::CancelWithdrawal(a)) => {
            let deposit = before
                .deposit(&a.creator)
                .ok_or_else(|| Violation("a withdrawal was canceled on no deposit".into()))?;
            require(signers.contains(&deposit.owner), || {
                "a withdrawal was canceled without the owner key".into()
            })?;
            require(
                params.withdrawal_cancel && deposit.pending.is_some(),
                || "a cancel succeeded with nothing to cancel or where it is not adopted".into(),
            )?;
            require(
                after
                    .deposit(&a.creator)
                    .is_some_and(|d| d.pending.is_none()),
                || "a canceled withdrawal is still pending".into(),
            )?;
            deposit_touched = Some(a.creator);
        }
        TxInstruction::Payment(Instruction::CompleteWithdrawal(a)) => {
            let deposit = before
                .deposit(&a.creator)
                .ok_or_else(|| Violation("a withdrawal completed on no deposit".into()))?;
            require(signers.contains(&deposit.owner), || {
                "a withdrawal completed without the owner key".into()
            })?;
            require(deposit.claims == 0, || {
                "a withdrawal completed with claims outstanding".into()
            })?;
            require(
                deposit.pending.is_some_and(|p| slot >= p.unlock_slot),
                || "a withdrawal completed before its unlock slot".into(),
            )?;
            let Outcome::WithdrawalCompleted {
                fund_amount,
                escrow_amount,
            } = *outcome
            else {
                return Err(Violation("a completion reported another outcome".into()));
            };
            require(
                after
                    .token_accounts()
                    .get(&a.destination)
                    .is_some_and(|d| d.mint == deposit.mint),
                || "a withdrawal went to an account of another mint".into(),
            )?;
            tokens_expected = expected(&[
                (deposit.fund, -i128::from(fund_amount)),
                (deposit.escrow, -i128::from(escrow_amount)),
                (a.destination, i128::from(fund_amount)),
                (a.destination, i128::from(escrow_amount)),
            ]);
            require(
                after
                    .deposit(&a.creator)
                    .is_some_and(|d| d.pending.is_none()),
                || "a completed withdrawal is still pending".into(),
            )?;
            deposit_touched = Some(a.creator);
        }
        TxInstruction::Payment(Instruction::Redeem(a)) => {
            require(signers.contains(&a.recipient), || {
                "a ticket was redeemed without the recipient's signature".into()
            })?;
            require(slot <= a.expiry, || "an expired ticket was redeemed".into())?;
            let Outcome::Redeemed(r) = *outcome else {
                return Err(Violation("a redemption reported another outcome".into()));
            };
            require(r.ticket_hash == a.ticket_hash(before.program_id()), || {
                "a redemption reported the wrong ticket hash".into()
            })?;
            require(
                before.receipt(&r.ticket_hash).is_none()
                    && !before.audit().tickets.contains_key(&r.ticket_hash),
                || "a ticket was redeemed a second time".into(),
            )?;
            let deposit = before
                .deposit(&a.creator)
                .ok_or_else(|| Violation("a ticket was redeemed against no deposit".into()))?;
            require(a.fund == deposit.fund && a.escrow == deposit.escrow, || {
                "a redemption named accounts that are not the deposit's".into()
            })?;
            let fund_held = before.balance(&deposit.fund);
            let escrow_held = before.balance(&deposit.escrow);
            require(r.payout <= a.face_value, || {
                "a payout exceeded the face value".into()
            })?;
            require(
                r.paid == r.payout.min(fund_held) && r.owed == r.payout - r.paid,
                || "a redemption did not pay what the fund could cover".into(),
            )?;
            require(r.slashed == (fund_held < r.payout), || {
                "the escrow was burned when the fund covered the payout, or spared when it did not"
                    .into()
            })?;
            require(r.burned == if r.slashed { escrow_held } else { 0 }, || {
                "a slash did not burn exactly what the escrow held".into()
            })?;
            // The escrow's loss appears below as a burn and as nothing
            // else: no token account gains it.
            tokens_expected = expected(&[
                (deposit.fund, -i128::from(r.paid)),
                (a.payout_account, i128::from(r.paid)),
                (deposit.escrow, -i128::from(r.burned)),
            ]);
            burns_expected = expected(&[(deposit.mint, i128::from(r.burned))]);
            let receipt = after
                .receipt(&r.ticket_hash)
                .ok_or_else(|| Violation("a redemption left no receipt".into()))?;
            require(
                receipt.owed == r.owed
                    && receipt.creator == a.creator
                    && receipt.expiry == a.expiry
                    && receipt.payout_account == a.payout_account
                    && receipt.payer == a.recipient,
                || "a receipt does not record the redemption".into(),
            )?;
            require(
                after.deposit(&a.creator).is_some_and(|d| {
                    u128::from(d.claims) == u128::from(deposit.claims) + u128::from(r.owed)
                }),
                || "a claim was not added to the deposit's total".into(),
            )?;
            lamports_expected = expected(&[(a.recipient, -i128::from(receipt.rent))]);
            deposit_touched = Some(a.creator);
            receipt_touched = Some(r.ticket_hash);
        }
        TxInstruction::Payment(Instruction::SettleClaim(a)) => {
            let receipt = before
                .receipt(&a.ticket_hash)
                .ok_or_else(|| Violation("a claim was settled on no receipt".into()))?;
            let deposit = before
                .deposit(&receipt.creator)
                .ok_or_else(|| Violation("a claim was settled against no deposit".into()))?;
            let Outcome::ClaimSettled { paid, still_owed } = *outcome else {
                return Err(Violation("a settlement reported another outcome".into()));
            };
            require(
                paid > 0
                    && paid <= receipt.owed
                    && paid == receipt.owed.min(before.balance(&deposit.fund))
                    && still_owed == receipt.owed - paid,
                || "a settlement paid more than was owed or than the fund held".into(),
            )?;
            tokens_expected = expected(&[
                (deposit.fund, -i128::from(paid)),
                (receipt.payout_account, i128::from(paid)),
            ]);
            require(
                after
                    .receipt(&a.ticket_hash)
                    .is_some_and(|r| r.owed == still_owed),
                || "a settlement did not reduce the receipt".into(),
            )?;
            require(
                after
                    .deposit(&receipt.creator)
                    .is_some_and(|d| d.claims == deposit.claims - paid),
                || "a settlement did not reduce the deposit's total".into(),
            )?;
            deposit_touched = Some(receipt.creator);
            receipt_touched = Some(a.ticket_hash);
        }
        TxInstruction::Payment(Instruction::CloseReceipt(a)) => {
            let receipt = before
                .receipt(&a.ticket_hash)
                .ok_or_else(|| Violation("a receipt that did not exist was closed".into()))?;
            require(slot > receipt.expiry, || {
                "a receipt was closed before its ticket expired".into()
            })?;
            require(receipt.owed == 0, || {
                "a receipt was closed with an amount still owed".into()
            })?;
            require(
                params.receipt_closer == ReceiptCloser::Anyone || signers.contains(&receipt.payer),
                || "a receipt was closed without its payer's signature".into(),
            )?;
            require(after.receipt(&a.ticket_hash).is_none(), || {
                "a closed receipt still exists".into()
            })?;
            lamports_expected = expected(&[(receipt.payer, i128::from(receipt.rent))]);
            receipt_touched = Some(a.ticket_hash);
        }
    }

    require(tokens == tokens_expected, || {
        format!("token balances changed by {tokens:?}, where the rules allow {tokens_expected:?}")
    })?;
    require(lamports == lamports_expected, || {
        format!("lamports changed by {lamports:?}, where the rules allow {lamports_expected:?}")
    })?;
    require(burns == burns_expected, || {
        format!("burns changed by {burns:?}, where the rules allow {burns_expected:?}")
    })?;
    for creator in before.deposits().keys().chain(after.deposits().keys()) {
        require(
            Some(*creator) == deposit_touched || before.deposit(creator) == after.deposit(creator),
            || {
                format!(
                    "the deposit of {} changed, and the instruction does not concern it",
                    short(creator)
                )
            },
        )?;
    }
    for hash in before.receipts().keys().chain(after.receipts().keys()) {
        require(
            Some(*hash) == receipt_touched || before.receipt(hash) == after.receipt(hash),
            || {
                format!(
                    "receipt {} changed, and the instruction does not concern it",
                    short(hash)
                )
            },
        )?;
    }
    // Owner, mint, and kind of a token account never change, and accounts
    // appear or vanish only with their deposit.
    for at in before
        .token_accounts()
        .keys()
        .chain(after.token_accounts().keys())
    {
        let (was, is) = (
            before.token_accounts().get(at),
            after.token_accounts().get(at),
        );
        let same = match (was, is) {
            (Some(was), Some(is)) => {
                was.owner == is.owner && was.mint == is.mint && was.holder == is.holder
            }
            (Some(account), None) | (None, Some(account)) => match account.holder {
                Holder::Wallet => false,
                Holder::Fund(d) | Holder::Escrow(d) => {
                    deposit_touched.is_some_and(|c| deposit_address(before.program_id(), &c) == d)
                }
            },
            (None, None) => true,
        };
        require(same, || {
            format!(
                "token account {} was created, removed, or reassigned",
                short(at)
            )
        })?;
    }
    Ok(())
}
