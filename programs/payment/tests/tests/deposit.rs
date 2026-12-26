//! Deposits and withdrawals, run in a Solana virtual machine with the
//! real system and token programs.

// The virtual machine's result type is large, and an instruction used more
// than once in a test reads most plainly when cloned where it is sent.
#![allow(clippy::result_large_err, clippy::cloned_ref_to_slice_refs)]

use fsp_payment::instruction::PaymentError;
use fsp_payment::state::{PendingWithdrawal, WITHDRAWAL_DELAY_SLOTS};
use fsp_payment_tests::{
    DepositAddresses, NEWER_TOKEN_PROGRAM, OpenDeposit, PROGRAM, TOKEN_PROGRAM, World,
    cancel_withdrawal, complete_withdrawal, request_withdrawal, token_transfer,
};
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

/// A world with a mint, a customer holding two keys, and tokens in the
/// customer's wallet.
struct Setup {
    w: World,
    mint: Address,
    creator: Keypair,
    owner: Keypair,
    wallet: Address,
    at: DepositAddresses,
}

fn setup() -> Setup {
    let mut w = World::new();
    let mint = w.add_mint();
    let creator = Keypair::new();
    let owner = Keypair::new();
    let wallet = w.add_token_account(&mint, &owner.pubkey(), 1_000_000);
    let at = DepositAddresses::of(&creator.pubkey());
    Setup {
        w,
        mint,
        creator,
        owner,
        wallet,
        at,
    }
}

impl Setup {
    fn open(&self) -> OpenDeposit {
        OpenDeposit::new(
            &self.w.recipient.pubkey(),
            &self.creator.pubkey(),
            &self.owner.pubkey(),
            &self.mint,
        )
    }

    /// Opens the deposit and puts 600 in the fund and 300 in the escrow.
    fn opened_and_funded(mut self) -> Self {
        let open = self.open().instruction();
        let owner = self.owner.pubkey();
        self.w
            .send_signed(
                &[
                    open,
                    token_transfer(&self.wallet, &self.at.fund, &owner, 600),
                    token_transfer(&self.wallet, &self.at.escrow, &owner, 300),
                ],
                &[&self.creator, &self.owner],
            )
            .unwrap();
        self
    }
}

#[test]
fn opening_makes_a_record_and_two_empty_token_accounts() {
    let mut s = setup();
    let meta =
        s.w.send_signed(&[s.open().instruction()], &[&s.creator, &s.owner])
            .unwrap();
    println!(
        "open-deposit: {} compute units",
        meta.compute_units_consumed
    );

    let record = s.w.deposit(&s.at.deposit);
    assert_eq!(record.creator, s.creator.pubkey().to_bytes());
    assert_eq!(record.owner, s.owner.pubkey().to_bytes());
    assert_eq!(record.mint, s.mint.to_bytes());
    assert_eq!(record.fund, s.at.fund.to_bytes());
    assert_eq!(record.escrow, s.at.escrow.to_bytes());
    assert_eq!((record.claims, record.pending), (0, None));

    for at in [s.at.fund, s.at.escrow] {
        let account = s.w.svm.get_account(&at).unwrap();
        assert_eq!(account.owner, TOKEN_PROGRAM);
        assert_eq!(account.data[..32], s.mint.to_bytes());
        // Only the deposit record's address, which only the program can
        // sign for, has authority over the tokens.
        assert_eq!(account.data[32..64], s.at.deposit.to_bytes());
        assert_eq!(s.w.tokens(&at), 0);
        // No delegate and no close authority.
        assert_eq!(account.data[72..76], [0; 4]);
        assert_eq!(account.data[129..133], [0; 4]);
    }
}

#[test]
fn both_the_creator_key_and_the_owner_key_must_sign() {
    let mut s = setup();
    let mut open = s.open();
    open.creator.1 = false;
    refused(
        s.w.send_signed(&[open.instruction()], &[&s.owner]),
        PaymentError::MissingCreatorSignature,
    );
    let mut open = s.open();
    open.owner.1 = false;
    refused(
        s.w.send_signed(&[open.instruction()], &[&s.creator]),
        PaymentError::MissingOwnerSignature,
    );
    assert!(s.w.svm.get_account(&s.at.deposit).is_none());
}

#[test]
fn one_key_may_serve_as_both() {
    let mut s = setup();
    let key = s.creator.pubkey();
    let open = OpenDeposit::new(&s.w.recipient.pubkey(), &key, &key, &s.mint);
    s.w.send_signed(&[open.instruction()], &[&s.creator])
        .unwrap();
    assert_eq!(s.w.deposit(&s.at.deposit).owner, key.to_bytes());
}

#[test]
fn the_three_addresses_must_be_the_derived_ones() {
    let mut s = setup();
    let other = DepositAddresses::of(&Keypair::new().pubkey());
    for (field, why) in [
        (0, PaymentError::DepositAddress),
        (1, PaymentError::FundAddress),
        (2, PaymentError::EscrowAddress),
    ] {
        let mut open = s.open();
        match field {
            0 => open.at.deposit = other.deposit,
            1 => open.at.fund = other.fund,
            _ => open.at.escrow = other.escrow,
        }
        refused(
            s.w.send_signed(&[open.instruction()], &[&s.creator, &s.owner]),
            why,
        );
    }
    // The fund and the escrow cannot be swapped either.
    let mut open = s.open();
    (open.at.fund, open.at.escrow) = (open.at.escrow, open.at.fund);
    refused(
        s.w.send_signed(&[open.instruction()], &[&s.creator, &s.owner]),
        PaymentError::FundAddress,
    );
}

#[test]
fn a_deposit_cannot_be_opened_twice_and_its_owner_cannot_be_replaced() {
    let mut s = setup();
    s.w.send_signed(&[s.open().instruction()], &[&s.creator, &s.owner])
        .unwrap();
    // Whoever holds the creator key tries to name a new owner.
    let thief = Keypair::new();
    let again = OpenDeposit::new(
        &s.w.recipient.pubkey(),
        &s.creator.pubkey(),
        &thief.pubkey(),
        &s.mint,
    );
    refused(
        s.w.send_signed(&[again.instruction()], &[&s.creator, &thief]),
        PaymentError::DepositExists,
    );
    assert_eq!(
        s.w.deposit(&s.at.deposit).owner,
        s.owner.pubkey().to_bytes()
    );
}

#[test]
fn lamports_sent_ahead_to_the_addresses_do_not_block_opening() {
    // Anyone can send lamports to any address. If that could stop a
    // deposit from being opened, a creator key could be denied one.
    let mut s = setup();
    // The least an empty account may hold, more than a token account
    // needs, and something between.
    for (at, lamports) in [
        (s.at.deposit, 890_880),
        (s.at.fund, 5_000_000_000),
        (s.at.escrow, 1_000_000),
    ] {
        s.w.svm.airdrop(&at, lamports).unwrap();
    }
    s.w.send_signed(&[s.open().instruction()], &[&s.creator, &s.owner])
        .unwrap();
    assert_eq!(s.w.deposit(&s.at.deposit).claims, 0);
    assert_eq!(s.w.tokens(&s.at.fund), 0);
}

#[test]
fn only_a_mint_of_the_original_token_program_is_accepted() {
    let mut s = setup();
    let sign = |s: &mut Setup, open: OpenDeposit| {
        s.w.send_signed(&[open.instruction()], &[&s.creator, &s.owner])
    };

    // Wrapped SOL.
    let wrapped = Address::from_str_const("So11111111111111111111111111111111111111112");
    let mut data = vec![0u8; 82];
    data[44] = 9;
    data[45] = 1;
    s.w.put(wrapped, data.clone(), TOKEN_PROGRAM);
    let mut open = s.open();
    open.mint = wrapped;
    refused(sign(&mut s, open), PaymentError::MintNotAllowed);

    // A mint of the newer token program, with that program or with the
    // original named.
    let newer = Keypair::new().pubkey();
    s.w.put(newer, data.clone(), NEWER_TOKEN_PROGRAM);
    for token_program in [TOKEN_PROGRAM, NEWER_TOKEN_PROGRAM] {
        let mut open = s.open();
        open.mint = newer;
        open.token_program = token_program;
        refused(sign(&mut s, open), PaymentError::TokenProgram);
    }

    // A mint that was never initialized.
    let blank = Keypair::new().pubkey();
    s.w.put(blank, vec![0u8; 82], TOKEN_PROGRAM);
    let mut open = s.open();
    open.mint = blank;
    refused(sign(&mut s, open), PaymentError::MintNotAllowed);

    // A token account where the mint should be.
    let mut open = s.open();
    open.mint = s.wallet;
    assert_eq!(
        failure(sign(&mut s, open)),
        InstructionError::InvalidAccountData
    );
    assert!(s.w.svm.get_account(&s.at.deposit).is_none());
}

#[test]
fn anyone_can_fund_a_deposit_and_no_key_can_take_from_it_directly() {
    let mut s = setup().opened_and_funded();
    assert_eq!(
        (s.w.tokens(&s.at.fund), s.w.tokens(&s.at.escrow)),
        (600, 300)
    );
    assert_eq!(s.w.tokens(&s.wallet), 1_000_000 - 900);

    // Neither key has authority over the token accounts.
    for key in [&s.owner, &s.creator] {
        let take = token_transfer(&s.at.fund, &s.wallet, &key.pubkey(), 1);
        let result = s.w.send_signed(&[take], &[key]);
        assert!(result.is_err());
    }
    assert_eq!(s.w.tokens(&s.at.fund), 600);
}

#[test]
fn a_withdrawal_waits_out_its_delay_and_pays_what_was_asked() {
    let mut s = setup().opened_and_funded();
    let owner = s.owner.pubkey();
    let requested_at = s.w.slot();
    s.w.send_signed(
        &[request_withdrawal(&owner, &s.at.deposit, 250, 300)],
        &[&s.owner],
    )
    .unwrap();
    let unlock_slot = requested_at + WITHDRAWAL_DELAY_SLOTS;
    assert_eq!(
        s.w.deposit(&s.at.deposit).pending,
        Some(PendingWithdrawal {
            fund: 250,
            escrow: 300,
            unlock_slot
        })
    );

    let complete = complete_withdrawal(&owner, &s.at, &s.wallet);
    refused(
        s.w.send_signed(&[complete.clone()], &[&s.owner]),
        PaymentError::WithdrawalLocked,
    );
    s.w.svm.warp_to_slot(unlock_slot - 1);
    refused(
        s.w.send_signed(&[complete.clone()], &[&s.owner]),
        PaymentError::WithdrawalLocked,
    );
    assert_eq!(
        (s.w.tokens(&s.at.fund), s.w.tokens(&s.at.escrow)),
        (600, 300)
    );

    s.w.svm.warp_to_slot(unlock_slot);
    let meta = s.w.send_signed(&[complete.clone()], &[&s.owner]).unwrap();
    println!(
        "complete-withdrawal: {} compute units",
        meta.compute_units_consumed
    );
    assert_eq!((s.w.tokens(&s.at.fund), s.w.tokens(&s.at.escrow)), (350, 0));
    assert_eq!(s.w.tokens(&s.wallet), 1_000_000 - 900 + 550);
    assert_eq!(s.w.deposit(&s.at.deposit).pending, None);

    // It is spent: a second completion needs a second request.
    refused(
        s.w.send_signed(&[complete], &[&s.owner]),
        PaymentError::NoWithdrawalPending,
    );
}

#[test]
fn a_withdrawal_pays_what_is_held_when_that_is_less_than_was_asked() {
    let mut s = setup().opened_and_funded();
    let owner = s.owner.pubkey();
    s.w.send_signed(
        &[request_withdrawal(&owner, &s.at.deposit, u64::MAX, 1_000)],
        &[&s.owner],
    )
    .unwrap();
    s.w.svm.warp_to_slot(s.w.slot() + WITHDRAWAL_DELAY_SLOTS);
    s.w.send_signed(
        &[complete_withdrawal(&owner, &s.at, &s.wallet)],
        &[&s.owner],
    )
    .unwrap();
    assert_eq!((s.w.tokens(&s.at.fund), s.w.tokens(&s.at.escrow)), (0, 0));
    assert_eq!(s.w.tokens(&s.wallet), 1_000_000);
}

#[test]
fn the_creator_key_cannot_withdraw() {
    // The ticket key lives on the customer's device and signs tickets all
    // day. Stealing it must not be enough to take the deposit.
    let mut s = setup().opened_and_funded();
    let creator = s.creator.pubkey();
    let owner = s.owner.pubkey();
    refused(
        s.w.send_signed(
            &[request_withdrawal(&creator, &s.at.deposit, 1, 0)],
            &[&s.creator],
        ),
        PaymentError::MissingOwnerSignature,
    );
    // Nor is naming the owner without its signature enough.
    let mut unsigned = request_withdrawal(&owner, &s.at.deposit, 1, 0);
    unsigned.accounts[0].is_signer = false;
    refused(
        s.w.send_signed(&[unsigned], &[]),
        PaymentError::MissingOwnerSignature,
    );

    // With a request made honestly, the creator key cannot cancel or
    // complete it either.
    s.w.send_signed(
        &[request_withdrawal(&owner, &s.at.deposit, 1, 0)],
        &[&s.owner],
    )
    .unwrap();
    s.w.svm.warp_to_slot(s.w.slot() + WITHDRAWAL_DELAY_SLOTS);
    let thief_account = s.w.add_token_account(&s.mint, &creator, 0);
    for ix in [
        cancel_withdrawal(&creator, &s.at.deposit),
        complete_withdrawal(&creator, &s.at, &thief_account),
    ] {
        refused(
            s.w.send_signed(&[ix], &[&s.creator]),
            PaymentError::MissingOwnerSignature,
        );
    }
    assert_eq!(s.w.tokens(&thief_account), 0);
}

#[test]
fn requests_are_one_at_a_time_and_can_be_canceled() {
    let mut s = setup().opened_and_funded();
    let owner = s.owner.pubkey();
    let request = |fund, escrow| request_withdrawal(&owner, &s.at.deposit, fund, escrow);
    let (zero, first, second) = (request(0, 0), request(10, 0), request(20, 0));
    let cancel = cancel_withdrawal(&owner, &s.at.deposit);

    refused(
        s.w.send_signed(&[zero], &[&s.owner]),
        PaymentError::NothingRequested,
    );
    refused(
        s.w.send_signed(&[cancel.clone()], &[&s.owner]),
        PaymentError::NoWithdrawalPending,
    );
    s.w.send_signed(&[first], &[&s.owner]).unwrap();
    refused(
        s.w.send_signed(&[second.clone()], &[&s.owner]),
        PaymentError::WithdrawalPending,
    );
    assert_eq!(s.w.deposit(&s.at.deposit).pending.unwrap().fund, 10);

    s.w.send_signed(&[cancel], &[&s.owner]).unwrap();
    assert_eq!(s.w.deposit(&s.at.deposit).pending, None);

    // A new request starts a new delay from the slot it is made in.
    s.w.svm.warp_to_slot(5_000);
    s.w.send_signed(&[second], &[&s.owner]).unwrap();
    assert_eq!(
        s.w.deposit(&s.at.deposit).pending.unwrap().unlock_slot,
        5_000 + WITHDRAWAL_DELAY_SLOTS
    );
}

#[test]
fn a_withdrawal_takes_only_from_its_own_deposit_and_pays_only_outside_it() {
    let mut s = setup().opened_and_funded();
    let owner = s.owner.pubkey();

    // A second deposit, of another customer, with tokens in it.
    let (victim_creator, victim_owner) = (Keypair::new(), Keypair::new());
    let victim = DepositAddresses::of(&victim_creator.pubkey());
    let open = OpenDeposit::new(
        &s.w.recipient.pubkey(),
        &victim_creator.pubkey(),
        &victim_owner.pubkey(),
        &s.mint,
    );
    s.w.send_signed(
        &[
            open.instruction(),
            token_transfer(&s.wallet, &victim.fund, &owner, 5_000),
        ],
        &[&victim_creator, &victim_owner, &s.owner],
    )
    .unwrap();

    s.w.send_signed(
        &[request_withdrawal(&owner, &s.at.deposit, 5_000, 5_000)],
        &[&s.owner],
    )
    .unwrap();
    s.w.svm.warp_to_slot(s.w.slot() + WITHDRAWAL_DELAY_SLOTS);

    // The owner's own record, with the victim's token accounts.
    let mut mixed = s.at;
    mixed.fund = victim.fund;
    refused(
        s.w.send_signed(
            &[complete_withdrawal(&owner, &mixed, &s.wallet)],
            &[&s.owner],
        ),
        PaymentError::FundAddress,
    );
    let mut mixed = s.at;
    mixed.escrow = victim.fund;
    refused(
        s.w.send_signed(
            &[complete_withdrawal(&owner, &mixed, &s.wallet)],
            &[&s.owner],
        ),
        PaymentError::EscrowAddress,
    );
    // The victim's record, signed by this owner.
    refused(
        s.w.send_signed(
            &[complete_withdrawal(&owner, &victim, &s.wallet)],
            &[&s.owner],
        ),
        PaymentError::MissingOwnerSignature,
    );
    assert_eq!(s.w.tokens(&victim.fund), 5_000);

    // Into the deposit's own accounts.
    for destination in [s.at.fund, s.at.escrow] {
        refused(
            s.w.send_signed(
                &[complete_withdrawal(&owner, &s.at, &destination)],
                &[&s.owner],
            ),
            PaymentError::DestinationIsDepositAccount,
        );
    }

    // Into an account of another mint: the token program refuses, and
    // the request is still pending afterward.
    let other_mint = s.w.add_mint();
    let wrong = s.w.add_token_account(&other_mint, &owner, 0);
    assert!(
        s.w.send_signed(&[complete_withdrawal(&owner, &s.at, &wrong)], &[&s.owner])
            .is_err()
    );
    assert!(s.w.deposit(&s.at.deposit).pending.is_some());
    assert_eq!(
        (s.w.tokens(&s.at.fund), s.w.tokens(&s.at.escrow)),
        (600, 300)
    );
}

#[test]
fn an_account_that_is_not_a_deposit_record_is_refused() {
    let mut s = setup().opened_and_funded();
    let owner = s.owner.pubkey();
    // A perfect copy of the record, with the thief as owner, in an
    // account the program does not own.
    let thief = Keypair::new();
    s.w.svm.airdrop(&thief.pubkey(), 1_000_000_000).unwrap();
    let mut record = s.w.deposit(&s.at.deposit);
    record.owner = thief.pubkey().to_bytes();
    let forged = Keypair::new().pubkey();
    s.w.put(forged, record.encode().to_vec(), thief.pubkey());
    refused(
        s.w.send_signed(
            &[request_withdrawal(&thief.pubkey(), &forged, 600, 300)],
            &[&thief],
        ),
        PaymentError::NotADeposit,
    );
    // A token account of the deposit, which the token program owns.
    refused(
        s.w.send_signed(&[request_withdrawal(&owner, &s.at.fund, 1, 0)], &[&s.owner]),
        PaymentError::NotADeposit,
    );
    assert_ne!(forged, PROGRAM);
}

#[test]
fn arguments_of_the_wrong_length_are_refused() {
    let mut s = setup().opened_and_funded();
    let owner = s.owner.pubkey();
    let mut short = request_withdrawal(&owner, &s.at.deposit, 1, 1);
    short.data.pop();
    let mut long = cancel_withdrawal(&owner, &s.at.deposit);
    long.data.push(0);
    let mut open = s.open().instruction();
    open.data.push(0);
    for (ix, signers) in [
        (short, vec![&s.owner]),
        (long, vec![&s.owner]),
        (open, vec![&s.creator, &s.owner]),
    ] {
        assert_eq!(
            failure(s.w.send_signed(&[ix], &signers)),
            InstructionError::InvalidInstructionData
        );
    }
}
