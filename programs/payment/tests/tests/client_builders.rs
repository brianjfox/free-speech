//! The instructions as the server and clients build them (`fsp-chain`),
//! run against the program. The other tests here build instructions of
//! their own, the better to get them wrong on purpose. This one checks
//! that the builders everything else uses put the right accounts in the
//! right order, for the instructions that cannot be waited for on a live
//! validator: a withdrawal takes a day to unlock, and a receipt can be
//! closed only after its ticket expires.

use fsp_chain::build;
use fsp_payment::state::{PendingWithdrawal, WITHDRAWAL_DELAY_SLOTS};
use fsp_payment_tests::{PROGRAM, World};
use solana_keypair::Keypair;
use solana_signer::Signer;

#[test]
fn a_deposit_lives_its_whole_life_through_the_client_builders() {
    let mut w = World::new();
    let payer = w.recipient.pubkey();
    let creator = w.creator_keypair();
    let owner = Keypair::new();
    let mint = w.add_mint();
    let purse = w.add_token_account(&mint, &owner.pubkey(), 1_000_000_000);
    let till = w.add_token_account(&mint, &payer, 0);
    let at = build::DepositAddresses::of(&PROGRAM, &w.creator_key());

    // Open and fill.
    w.send_signed(
        &[
            build::open_deposit(&PROGRAM, &payer, &creator.pubkey(), &owner.pubkey(), &mint),
            build::token_transfer(&purse, &at.fund, &owner.pubkey(), 5_000_000),
            build::token_transfer(&purse, &at.escrow, &owner.pubkey(), 1_000_000),
        ],
        &[&creator, &owner],
    )
    .unwrap();

    // A winner is redeemed, and its receipt closed once it has expired.
    let (ticket, rand) = w.winning_ticket(1);
    w.send(&build::redeem(&ticket, rand, &mint, &till)).unwrap();
    assert_eq!(w.tokens(&till), 1_000_000);
    let receipt = build::receipt_of(&ticket);
    let close = build::close_receipt(&PROGRAM, &payer, &receipt);
    assert!(
        w.send(std::slice::from_ref(&close)).is_err(),
        "not before expiry"
    );
    w.svm.warp_to_slot(ticket.expiry + 1);
    w.send(&[close]).unwrap();
    assert!(w.svm.get_account(&receipt).is_none_or(|a| a.lamports == 0));

    // A winner larger than the fund leaves a claim, which anyone settles
    // once the fund is refilled.
    let slot = w.slot();
    let (large, rand) = w.ticket(2, 6_000_000, u64::MAX, slot + 500, slot + 1_000);
    w.send(&build::redeem(&large, rand, &mint, &till)).unwrap();
    assert_eq!(w.deposit(&at.deposit).claims, 2_000_000);
    w.send_signed(
        &[
            build::token_transfer(&purse, &at.fund, &owner.pubkey(), 3_000_000),
            build::settle_claim(&PROGRAM, &build::receipt_of(&large), &at, &till),
        ],
        &[&owner],
    )
    .unwrap();
    assert_eq!(w.deposit(&at.deposit).claims, 0);
    assert_eq!(w.tokens(&till), 7_000_000);

    // A withdrawal is asked for, canceled, asked for again, and
    // completed after its delay.
    let request = build::request_withdrawal(&PROGRAM, &owner.pubkey(), &at.deposit, 400_000, 0);
    w.send_signed(std::slice::from_ref(&request), &[&owner])
        .unwrap();
    w.send_signed(
        &[build::cancel_withdrawal(
            &PROGRAM,
            &owner.pubkey(),
            &at.deposit,
        )],
        &[&owner],
    )
    .unwrap();
    assert_eq!(w.deposit(&at.deposit).pending, None);
    let asked_at = w.slot();
    w.send_signed(&[request], &[&owner]).unwrap();
    assert_eq!(
        w.deposit(&at.deposit).pending,
        Some(PendingWithdrawal {
            fund: 400_000,
            escrow: 0,
            unlock_slot: asked_at + WITHDRAWAL_DELAY_SLOTS
        })
    );
    let complete = build::complete_withdrawal(&PROGRAM, &owner.pubkey(), &at, &purse);
    assert!(
        w.send_signed(std::slice::from_ref(&complete), &[&owner])
            .is_err()
    );
    w.svm.warp_to_slot(asked_at + WITHDRAWAL_DELAY_SLOTS);
    let before = w.tokens(&purse);
    w.send_signed(&[complete], &[&owner]).unwrap();
    assert_eq!(w.tokens(&purse), before + 400_000);
    assert_eq!(w.tokens(&at.fund), 600_000);
}
