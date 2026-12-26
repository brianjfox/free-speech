//! Redemption, claims, and receipts, run in a Solana virtual machine with
//! the real Ed25519, system, and token programs.

// The virtual machine's result type is large, and an instruction used more
// than once in a test reads most plainly when cloned where it is sent.
#![allow(clippy::result_large_err, clippy::cloned_ref_to_slice_refs)]

use ed25519_dalek::{Signer as _, SigningKey};
use fsp_payment::instruction::PaymentError;
use fsp_payment::state::{DECAY_INTERVAL_SLOTS, WITHDRAWAL_DELAY_SLOTS};
use fsp_payment_tests::{
    DepositAddresses, OpenDeposit, Redeem, World, close_receipt, complete_withdrawal, receipt_of,
    request_withdrawal, settle_claim, signature_check, token_transfer,
};
use fsp_wire::hash::Sha2;
use fsp_wire::ticket::payout_at;
use litesvm::types::TransactionResult;
use solana_address::Address;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;

fn failure(result: TransactionResult) -> InstructionError {
    match result {
        Ok(meta) => panic!("accepted: {:?}", meta.logs),
        Err(failed) => match failed.err {
            TransactionError::InstructionError(_, e) => e,
            other => panic!("{other:?}"),
        },
    }
}

fn refused(result: TransactionResult, why: PaymentError) {
    assert_eq!(failure(result), InstructionError::Custom(why as u32));
}

const FACE: u64 = 1_000;
const DECAY_START: u64 = 50_000;
const EXPIRY: u64 = 100_000;

/// A customer with an open deposit, and a seller with a token account.
struct Setup {
    w: World,
    mint: Address,
    owner: Keypair,
    /// The customer's wallet, with plenty in it.
    wallet: Address,
    at: DepositAddresses,
    /// The seller's token account.
    seller: Address,
}

fn setup(fund: u64, escrow: u64) -> Setup {
    let mut w = World::new();
    let mint = w.add_mint();
    let creator = w.creator_keypair();
    let owner = Keypair::new();
    let wallet = w.add_token_account(&mint, &owner.pubkey(), 1_000_000);
    let at = DepositAddresses::of(&creator.pubkey());
    let seller = w.add_token_account(&mint, &w.recipient.pubkey(), 0);
    let open = OpenDeposit::new(
        &w.recipient.pubkey(),
        &creator.pubkey(),
        &owner.pubkey(),
        &mint,
    );
    w.send_signed(&[open.instruction()], &[&creator, &owner])
        .unwrap();
    let mut s = Setup {
        w,
        mint,
        owner,
        wallet,
        at,
        seller,
    };
    s.fund(fund, escrow);
    s
}

impl Setup {
    /// Adds to the fund and the escrow from the customer's wallet.
    fn fund(&mut self, fund: u64, escrow: u64) {
        let owner = self.owner.pubkey();
        let mut ixs = Vec::new();
        if fund > 0 {
            ixs.push(token_transfer(&self.wallet, &self.at.fund, &owner, fund));
        }
        if escrow > 0 {
            ixs.push(token_transfer(
                &self.wallet,
                &self.at.escrow,
                &owner,
                escrow,
            ));
        }
        if !ixs.is_empty() {
            self.w.send_signed(&ixs, &[&self.owner]).unwrap();
        }
    }

    /// A winning ticket of the standard terms, and its redemption.
    fn winner(&self, nonce: u8) -> Redeem {
        let (ticket, rand) = self.w.ticket(nonce, FACE, u64::MAX, DECAY_START, EXPIRY);
        Redeem::new(&ticket, rand, &self.mint, &self.seller)
    }

    fn balances(&self) -> (u64, u64, u64) {
        (
            self.w.tokens(&self.at.fund),
            self.w.tokens(&self.at.escrow),
            self.w.tokens(&self.seller),
        )
    }
}

#[test]
fn a_winner_is_paid_in_full_from_the_fund() {
    let mut s = setup(5_000, 2_000);
    let supply = s.w.supply(&s.mint);
    let redeem = s.winner(1);
    let meta = s.w.send(&redeem.with_check()).unwrap();
    println!("redeem: {} compute units", meta.compute_units_consumed);

    assert_eq!(s.balances(), (4_000, 2_000, 1_000));
    assert_eq!(s.w.supply(&s.mint), supply);
    let receipt = s.w.receipt(&redeem.receipt);
    assert_eq!(receipt.creator, redeem.ticket.creator);
    assert_eq!(receipt.payout_account, s.seller.to_bytes());
    assert_eq!(receipt.payer, s.w.recipient.pubkey().to_bytes());
    assert_eq!((receipt.expiry, receipt.owed), (EXPIRY, 0));
    assert_eq!(s.w.deposit(&s.at.deposit).claims, 0);
}

#[test]
fn a_ticket_is_redeemed_once() {
    let mut s = setup(5_000, 2_000);
    let redeem = s.winner(1);
    s.w.send(&redeem.with_check()).unwrap();
    refused(
        s.w.send(&redeem.with_check()),
        PaymentError::AlreadyRedeemed,
    );
    // Nor twice in one transaction.
    let other = s.winner(2);
    let [check, ix] = other.with_check();
    refused(
        s.w.send(&[check.clone(), ix.clone(), check, ix]),
        PaymentError::AlreadyRedeemed,
    );
    assert_eq!(s.balances(), (4_000, 2_000, 1_000));
}

#[test]
fn the_payout_decays_as_the_arithmetic_of_the_wire_crate_says() {
    let mut s = setup(5_000, 2_000);
    let mut expected_total = 0;
    for (nonce, slot) in [
        (1, DECAY_START),
        (2, DECAY_START + DECAY_INTERVAL_SLOTS - 1),
        (3, DECAY_START + DECAY_INTERVAL_SLOTS),
        (4, DECAY_START + 3 * DECAY_INTERVAL_SLOTS + 17),
    ] {
        s.w.svm.warp_to_slot(slot);
        let before = s.w.tokens(&s.seller);
        s.w.send(&s.winner(nonce).with_check()).unwrap();
        let expected = payout_at(FACE, DECAY_START, DECAY_INTERVAL_SLOTS, slot);
        assert_eq!(s.w.tokens(&s.seller) - before, expected, "slot {slot}");
        expected_total += expected;
    }
    // Full, full, half, an eighth.
    assert_eq!(expected_total, 1_000 + 1_000 + 500 + 125);
    assert_eq!(s.w.tokens(&s.at.escrow), 2_000);
}

#[test]
fn a_winner_the_fund_cannot_cover_takes_what_is_there_and_the_escrow_burns() {
    let mut s = setup(300, 2_000);
    let supply = s.w.supply(&s.mint);
    let redeem = s.winner(1);
    let meta = s.w.send(&redeem.with_check()).unwrap();
    println!(
        "redeem with slash: {} compute units",
        meta.compute_units_consumed
    );

    // The seller has the 300. The escrow is gone from the supply, not
    // moved to anyone.
    assert_eq!(s.balances(), (0, 0, 300));
    assert_eq!(s.w.supply(&s.mint), supply - 2_000);
    assert_eq!(s.w.receipt(&redeem.receipt).owed, 700);
    assert_eq!(s.w.deposit(&s.at.deposit).claims, 700);
}

#[test]
fn an_exactly_covered_winner_is_not_a_slash() {
    let mut s = setup(1_000, 2_000);
    s.w.send(&s.winner(1).with_check()).unwrap();
    assert_eq!(s.balances(), (0, 2_000, 1_000));
    assert_eq!(s.w.deposit(&s.at.deposit).claims, 0);
}

#[test]
fn a_winner_short_by_the_smallest_unit_is_a_slash() {
    let mut s = setup(999, 2_000);
    let redeem = s.winner(1);
    s.w.send(&redeem.with_check()).unwrap();
    assert_eq!(s.balances(), (0, 0, 999));
    assert_eq!(s.w.receipt(&redeem.receipt).owed, 1);
    assert_eq!(s.w.deposit(&s.at.deposit).claims, 1);
}

#[test]
fn winners_after_a_slash_are_still_recorded_and_still_owed() {
    // Nothing in the fund and nothing in the escrow.
    let mut s = setup(0, 0);
    let (first, second) = (s.winner(1), s.winner(2));
    s.w.send(&first.with_check()).unwrap();
    s.w.send(&second.with_check()).unwrap();
    assert_eq!(s.balances(), (0, 0, 0));
    assert_eq!(s.w.receipt(&first.receipt).owed, 1_000);
    assert_eq!(s.w.receipt(&second.receipt).owed, 1_000);
    assert_eq!(s.w.deposit(&s.at.deposit).claims, 2_000);
}

#[test]
fn claims_block_withdrawal_until_anyone_settles_them() {
    let mut s = setup(300, 2_000);
    let owner = s.owner.pubkey();
    let redeem = s.winner(1);
    s.w.send(&redeem.with_check()).unwrap();
    let settle = settle_claim(&redeem.receipt, &s.at, &s.seller);

    // With the fund empty there is nothing to settle with.
    refused(s.w.send(&[settle.clone()]), PaymentError::FundEmpty);

    // The customer refills and asks for it all back. The delay passes,
    // and the claim still stands in the way.
    s.fund(500, 0);
    s.w.send_signed(
        &[request_withdrawal(
            &owner,
            &s.at.deposit,
            u64::MAX,
            u64::MAX,
        )],
        &[&s.owner],
    )
    .unwrap();
    s.w.svm.warp_to_slot(s.w.slot() + WITHDRAWAL_DELAY_SLOTS);
    let complete = complete_withdrawal(&owner, &s.at, &s.wallet);
    refused(
        s.w.send_signed(&[complete.clone()], &[&s.owner]),
        PaymentError::ClaimsOutstanding,
    );

    // The seller settles from the fund without the customer's help. The
    // fund covers 500 of the 700.
    s.w.send(&[settle.clone()]).unwrap();
    assert_eq!(s.balances(), (0, 0, 800));
    assert_eq!(s.w.receipt(&redeem.receipt).owed, 200);
    assert_eq!(s.w.deposit(&s.at.deposit).claims, 200);
    refused(
        s.w.send_signed(&[complete.clone()], &[&s.owner]),
        PaymentError::ClaimsOutstanding,
    );

    // The rest, with more in the fund than is owed: only what is owed
    // moves.
    s.fund(900, 0);
    let meta = s.w.send(&[settle.clone()]).unwrap();
    println!(
        "settle-claim: {} compute units",
        meta.compute_units_consumed
    );
    assert_eq!(s.balances(), (700, 0, 1_000));
    assert_eq!(s.w.receipt(&redeem.receipt).owed, 0);
    assert_eq!(s.w.deposit(&s.at.deposit).claims, 0);
    refused(s.w.send(&[settle]), PaymentError::NothingOwed);

    // Now the withdrawal goes through.
    s.w.send_signed(&[complete], &[&s.owner]).unwrap();
    assert_eq!(s.w.tokens(&s.at.fund), 0);
}

#[test]
fn a_claim_is_paid_only_to_the_account_on_the_receipt_and_only_by_its_own_deposit() {
    let mut s = setup(0, 0);
    let redeem = s.winner(1);
    s.w.send(&redeem.with_check()).unwrap();
    s.fund(5_000, 0);

    // Someone else's token account.
    let thief = Keypair::new();
    let thief_account = s.w.add_token_account(&s.mint, &thief.pubkey(), 0);
    refused(
        s.w.send(&[settle_claim(&redeem.receipt, &s.at, &thief_account)]),
        PaymentError::PayoutAccountMismatch,
    );

    // Another customer's deposit, with a full fund.
    let (victim_creator, victim_owner) = (Keypair::new(), Keypair::new());
    let victim = DepositAddresses::of(&victim_creator.pubkey());
    let open = OpenDeposit::new(
        &s.w.recipient.pubkey(),
        &victim_creator.pubkey(),
        &victim_owner.pubkey(),
        &s.mint,
    );
    let owner = s.owner.pubkey();
    s.w.send_signed(
        &[
            open.instruction(),
            token_transfer(&s.wallet, &victim.fund, &owner, 5_000),
        ],
        &[&victim_creator, &victim_owner, &s.owner],
    )
    .unwrap();
    refused(
        s.w.send(&[settle_claim(&redeem.receipt, &victim, &s.seller)]),
        PaymentError::ReceiptDeposit,
    );
    let mut mixed = s.at;
    mixed.fund = victim.fund;
    refused(
        s.w.send(&[settle_claim(&redeem.receipt, &mixed, &s.seller)]),
        PaymentError::FundAddress,
    );
    // A deposit record where the receipt should be.
    refused(
        s.w.send(&[settle_claim(&s.at.deposit, &s.at, &s.seller)]),
        PaymentError::NotAReceipt,
    );
    assert_eq!(s.w.tokens(&victim.fund), 5_000);
    assert_eq!(s.w.tokens(&thief_account), 0);
}

#[test]
fn a_ticket_drawn_on_one_deposit_cannot_be_paid_from_another() {
    let mut s = setup(5_000, 2_000);
    // The attacker is a customer too, with a real deposit of little
    // value, and signs itself a winning ticket.
    let attacker_key = SigningKey::from_bytes(&[0xA7; 32]);
    let attacker = Keypair::new_from_array(attacker_key.to_bytes());
    let open = OpenDeposit::new(
        &s.w.recipient.pubkey(),
        &attacker.pubkey(),
        &attacker.pubkey(),
        &s.mint,
    );
    s.w.send_signed(&[open.instruction()], &[&attacker])
        .unwrap();

    let (mut ticket, rand) = s.w.ticket(1, FACE, u64::MAX, DECAY_START, EXPIRY);
    ticket.creator = attacker.pubkey().to_bytes();
    ticket.creator_sig = attacker_key.sign(&ticket.hash::<Sha2>()).to_bytes();

    // Presented against the victim's deposit, whole or in part.
    let mut redeem = Redeem::new(&ticket, rand, &s.mint, &s.seller);
    let own = redeem.at;
    redeem.at = s.at;
    refused(s.w.send(&redeem.with_check()), PaymentError::WrongDeposit);
    redeem.at = own;
    redeem.at.fund = s.at.fund;
    refused(s.w.send(&redeem.with_check()), PaymentError::FundAddress);
    redeem.at = own;
    redeem.at.escrow = s.at.escrow;
    refused(s.w.send(&redeem.with_check()), PaymentError::EscrowAddress);
    assert_eq!(s.balances(), (5_000, 2_000, 0));
}

#[test]
fn the_account_paid_must_be_the_recipients_and_of_the_deposits_token() {
    let mut s = setup(5_000, 2_000);
    let stranger = Keypair::new();
    let not_mine = s.w.add_token_account(&s.mint, &stranger.pubkey(), 0);
    let other_mint = s.w.add_mint();
    let other_token =
        s.w.add_token_account(&other_mint, &s.w.recipient.pubkey(), 0);

    let mut redeem = s.winner(1);
    redeem.payout_account = not_mine;
    refused(
        s.w.send(&redeem.with_check()),
        PaymentError::PayoutAccountOwner,
    );
    redeem.payout_account = other_token;
    refused(
        s.w.send(&redeem.with_check()),
        PaymentError::PayoutAccountMint,
    );
    for own in [s.at.fund, s.at.escrow] {
        redeem.payout_account = own;
        refused(
            s.w.send(&redeem.with_check()),
            PaymentError::PayoutAccountIsDepositAccount,
        );
    }
    // Another mint where the deposit's should be, to misdirect the burn.
    let mut redeem = s.winner(1);
    redeem.mint = other_mint;
    refused(s.w.send(&redeem.with_check()), PaymentError::MintAddress);
    // Another receipt address.
    let mut redeem = s.winner(1);
    redeem.receipt = receipt_of(&s.winner(2).ticket);
    refused(s.w.send(&redeem.with_check()), PaymentError::ReceiptAddress);
    assert_eq!(s.balances(), (5_000, 2_000, 0));
}

#[test]
fn redemption_makes_every_check_that_verification_alone_made() {
    let mut s = setup(5_000, 2_000);
    let redeem = s.winner(1);
    let hash = redeem.ticket.hash::<Sha2>();

    // No signature check.
    refused(
        s.w.send(&[redeem.instruction()]),
        PaymentError::NoSignatureCheck,
    );
    // A valid signature by someone else.
    let other = SigningKey::from_bytes(&[0xA7; 32]);
    let forged = signature_check(
        &other.verifying_key().to_bytes(),
        &other.sign(&hash).to_bytes(),
        &hash,
    );
    refused(
        s.w.send(&[forged, redeem.instruction()]),
        PaymentError::WrongSigner,
    );
    // Terms the creator did not sign.
    let mut richer = redeem.clone();
    richer.ticket.face_value = 5_000;
    richer.receipt = receipt_of(&richer.ticket);
    refused(
        s.w.send(&[
            fsp_payment_tests::ticket_check(&redeem.ticket),
            richer.instruction(),
        ]),
        PaymentError::WrongMessage,
    );
    // The recipient not signing.
    let payer = Keypair::new();
    s.w.svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    let mut unsigned = redeem.clone();
    unsigned.recipient.1 = false;
    let tx = solana_transaction::Transaction::new_signed_with_payer(
        &unsigned.with_check(),
        Some(&payer.pubkey()),
        &[&payer],
        s.w.svm.latest_blockhash(),
    );
    refused(
        s.w.svm.send_transaction(tx),
        PaymentError::MissingRecipientSignature,
    );
    // A loser.
    let (loser, rand) = s.w.ticket(2, FACE, 0, DECAY_START, EXPIRY);
    refused(
        s.w.send(&Redeem::new(&loser, rand, &s.mint, &s.seller).with_check()),
        PaymentError::NotAWinner,
    );
    // Expired.
    s.w.svm.warp_to_slot(EXPIRY + 1);
    refused(s.w.send(&redeem.with_check()), PaymentError::Expired);
    assert_eq!(s.balances(), (5_000, 2_000, 0));
}

#[test]
fn lamports_sent_ahead_to_a_receipts_address_do_not_block_redemption() {
    // The customer knows the hash of every ticket it issues. If sending
    // lamports to the receipt's address stopped the receipt from being
    // made, it could make its own tickets unredeemable.
    let mut s = setup(5_000, 2_000);
    let redeem = s.winner(1);
    s.w.svm.airdrop(&redeem.receipt, 10_000_000).unwrap();
    s.w.send(&redeem.with_check()).unwrap();
    assert_eq!(s.balances(), (4_000, 2_000, 1_000));
    refused(
        s.w.send(&redeem.with_check()),
        PaymentError::AlreadyRedeemed,
    );
}

#[test]
fn a_receipt_outlives_its_ticket_and_then_returns_its_deposit() {
    let mut s = setup(5_000, 2_000);
    let recipient = s.w.recipient.pubkey();
    let redeem = s.winner(1);
    s.w.send(&redeem.with_check()).unwrap();
    let held = s.w.svm.get_account(&redeem.receipt).unwrap().lamports;
    let close = close_receipt(&recipient, &redeem.receipt);

    // Not while the ticket could still be presented.
    refused(s.w.send(&[close.clone()]), PaymentError::ReceiptNotExpired);
    s.w.svm.warp_to_slot(EXPIRY);
    refused(s.w.send(&[close.clone()]), PaymentError::ReceiptNotExpired);
    s.w.svm.warp_to_slot(EXPIRY + 1);

    // Not by anyone but the recipient who paid for it.
    let stranger = Keypair::new();
    s.w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    refused(
        s.w.send_signed(
            &[close_receipt(&stranger.pubkey(), &redeem.receipt)],
            &[&stranger],
        ),
        PaymentError::MissingPayerSignature,
    );

    let before = s.w.svm.get_balance(&recipient).unwrap();
    let meta = s.w.send(&[close.clone()]).unwrap();
    assert_eq!(
        s.w.svm.get_balance(&recipient).unwrap(),
        before + held - meta.fee
    );
    // The receipt is gone, and the ticket is no better for it.
    assert!(
        s.w.svm
            .get_account(&redeem.receipt)
            .is_none_or(|a| a.lamports == 0 && a.data.is_empty())
    );
    refused(s.w.send(&redeem.with_check()), PaymentError::Expired);
    refused(s.w.send(&[close]), PaymentError::NotAReceipt);
}

#[test]
fn a_receipt_with_a_claim_on_it_cannot_be_closed() {
    let mut s = setup(0, 0);
    let recipient = s.w.recipient.pubkey();
    let redeem = s.winner(1);
    s.w.send(&redeem.with_check()).unwrap();
    s.w.svm.warp_to_slot(EXPIRY + 1);
    let close = close_receipt(&recipient, &redeem.receipt);
    refused(s.w.send(&[close.clone()]), PaymentError::ReceiptOwed);
    // A claim outlives the ticket's expiry and can still be settled.
    s.fund(1_000, 0);
    s.w.send(&[settle_claim(&redeem.receipt, &s.at, &s.seller)])
        .unwrap();
    assert_eq!(s.w.tokens(&s.seller), 1_000);
    s.w.send(&[close]).unwrap();
}
