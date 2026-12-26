//! The payment program on a local Solana validator, driven through this
//! crate: a deposit is opened and filled, read back, and drawn on by a
//! winning ticket; a ticket larger than the fund is paid in part and
//! leaves a claim.
//!
//! Skipped, with a note, where the Solana tools are missing: see
//! `fsp_chain::local`.

use fsp_chain::build::{self, DepositAddresses};
use fsp_chain::local::Validator;
use fsp_chain::{Address, Keypair, Signer, deposit};
use fsp_wire::hash::Sha2;
use fsp_wire::ticket::{Ticket, commitment};

fn ticket(
    program: &Address,
    creator: &Keypair,
    recipient: &Address,
    nonce: u8,
    face_value: u64,
    slot: u64,
) -> (Ticket, [u8; 32]) {
    let rand = [nonce ^ 0x5A; 32];
    let mut ticket = Ticket {
        program: program.to_bytes(),
        creator: creator.pubkey().to_bytes(),
        recipient: recipient.to_bytes(),
        rand_hash: commitment::<Sha2>(&rand),
        nonce: [nonce; 32],
        face_value,
        // Every ticket wins.
        win_prob: u64::MAX,
        decay_start: slot + 10_000,
        expiry: slot + 20_000,
        creator_sig: [0; 64],
    };
    ticket.creator_sig = creator
        .sign_message(&ticket.hash::<Sha2>())
        .as_ref()
        .try_into()
        .unwrap();
    (ticket, rand)
}

#[test]
fn a_deposit_is_opened_read_and_drawn_on() {
    let Some(validator) = Validator::start() else {
        return;
    };
    let (rpc, program) = (validator.rpc(), validator.program);

    // The customer: a wallet that pays fees and owns the deposit, and a
    // ticket key. The seller: one key that is paid and pays its own fees.
    let customer = Keypair::new();
    let creator = Keypair::new();
    let seller = Keypair::new();
    rpc.airdrop(&customer.pubkey(), 10_000_000_000).unwrap();
    rpc.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();

    // A test token, and 1,000 of it for the customer.
    let mint = validator.new_mint(&customer).unwrap();
    let purse = validator
        .new_token_account(&customer, &mint, &customer.pubkey())
        .unwrap();
    rpc.run(
        &[build::mint_to(
            &mint,
            &purse,
            &customer.pubkey(),
            1_000_000_000_000,
        )],
        &[&customer],
    )
    .unwrap();
    let till = validator
        .new_token_account(&seller, &mint, &seller.pubkey())
        .unwrap();

    // No deposit yet.
    let creator_key = creator.pubkey().to_bytes();
    assert_eq!(deposit::read(&rpc, &program, &creator_key).unwrap(), None);

    // Open it, and put 100 in the fund and 50 in the escrow.
    let at = DepositAddresses::of(&program, &creator_key);
    rpc.run(
        &[
            build::open_deposit(
                &program,
                &customer.pubkey(),
                &creator.pubkey(),
                &customer.pubkey(),
                &mint,
            ),
            build::token_transfer(&purse, &at.fund, &customer.pubkey(), 100_000_000_000),
            build::token_transfer(&purse, &at.escrow, &customer.pubkey(), 50_000_000_000),
        ],
        &[&customer, &creator],
    )
    .unwrap();
    let state = deposit::read(&rpc, &program, &creator_key)
        .unwrap()
        .expect("a deposit");
    assert_eq!(
        (state.fund, state.escrow),
        (100_000_000_000, 50_000_000_000)
    );
    assert_eq!(state.record.owner, customer.pubkey().to_bytes());
    let slot = rpc.slot().unwrap();
    assert!(state.backs(&mint.to_bytes(), 1_000_000_000, 50_000_000_000, slot + 100));
    assert!(!state.backs(&mint.to_bytes(), 1_000_000_000, 50_000_000_001, slot + 100));

    // A winning ticket for 1 token: simulated, then redeemed.
    let (won, rand) = ticket(&program, &creator, &seller.pubkey(), 1, 1_000_000_000, slot);
    let redeem = build::redeem(&won, rand, &mint, &till);
    let trial = rpc
        .simulate(&rpc.transaction(&redeem, &[&seller]).unwrap())
        .unwrap();
    assert_eq!(trial.error, None, "{:?}", trial.logs);
    eprintln!(
        "a redemption is {} bytes on the wire",
        fsp_chain::rpc::Rpc::wire_len(&rpc.transaction(&redeem, &[&seller]).unwrap())
    );
    let lamports = |who: &Keypair| rpc.account(&who.pubkey()).unwrap().unwrap().lamports;
    let before = lamports(&seller);
    rpc.run(&redeem, &[&seller]).unwrap();
    // What a redemption costs (build plan P-1.9).
    let receipt = rpc.account(&build::receipt_of(&won)).unwrap().unwrap();
    eprintln!(
        "a redemption: {} compute units, {} lamports in fees, {} lamports held by the receipt",
        trial.units,
        before - lamports(&seller) - receipt.lamports,
        receipt.lamports
    );
    assert_eq!(rpc.tokens(&till).unwrap(), Some(1_000_000_000));
    assert_eq!(rpc.tokens(&at.fund).unwrap(), Some(99_000_000_000));

    // The same ticket again is refused, before any fee is spent.
    let again = rpc
        .simulate(&rpc.transaction(&redeem, &[&seller]).unwrap())
        .unwrap();
    assert!(again.error.is_some());
    let balance = rpc.account(&seller.pubkey()).unwrap().unwrap().lamports;
    assert!(
        rpc.send(&rpc.transaction(&redeem, &[&seller]).unwrap())
            .is_err()
    );
    assert_eq!(
        rpc.account(&seller.pubkey()).unwrap().unwrap().lamports,
        balance
    );

    // A winner for more than the fund holds: paid in part, the escrow
    // burned, and the rest left as a claim, after which the deposit
    // backs nothing.
    let (large, rand) = ticket(
        &program,
        &creator,
        &seller.pubkey(),
        2,
        150_000_000_000,
        slot,
    );
    rpc.run(&build::redeem(&large, rand, &mint, &till), &[&seller])
        .unwrap();
    assert_eq!(rpc.tokens(&till).unwrap(), Some(100_000_000_000));
    let state = deposit::read(&rpc, &program, &creator_key)
        .unwrap()
        .expect("a deposit");
    assert_eq!((state.fund, state.escrow), (0, 0));
    assert_eq!(state.record.claims, 51_000_000_000);
    assert!(!state.backs(&mint.to_bytes(), 1, 0, slot + 100));

    // The customer refills the fund, and anyone settles the claim.
    rpc.run(
        &[
            build::token_transfer(&purse, &at.fund, &customer.pubkey(), 60_000_000_000),
            build::settle_claim(&program, &build::receipt_of(&large), &at, &till),
        ],
        &[&customer],
    )
    .unwrap();
    assert_eq!(rpc.tokens(&till).unwrap(), Some(151_000_000_000));
    let state = deposit::read(&rpc, &program, &creator_key)
        .unwrap()
        .expect("a deposit");
    assert_eq!((state.fund, state.record.claims), (9_000_000_000, 0));
}
