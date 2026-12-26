//! The attacks named in Section 6 of the build plan, one test each, named
//! after the attack.

use fsp_wire::hash::Sha2;
use fsp_wire::ticket::payout_at;

use super::support::{
    Customer, MINT, OTHER_MINT, Seller, World, check_for, key, params, redeem_tx_with, sign,
};
use crate::error::Error;
use crate::instruction::{
    CloseDeposit, DataSource, ED25519_PROGRAM, Instruction, Key, OpenDeposit, Outcome,
    RequestWithdrawal, SignatureCheck, Transaction, TxInstruction, WithdrawalRequest,
    deposit_address,
};
use crate::params::{DecayFloor, Params, PayoutDestination, SecondRequest, SignatureCheckLocation};

fn pair(w: &mut World) -> (Customer, Seller) {
    (w.opened(1, 1_000, 500, 0), w.seller(1))
}

fn payment(instruction: Instruction) -> TxInstruction {
    TxInstruction::Payment(instruction)
}

/// Supplies an Ed25519 instruction whose offsets point at data in a
/// different instruction, at a different key, or at a different message;
/// supplies one from a program that is not the built-in one; places it at
/// the wrong index.
#[test]
fn signature_spoofing() {
    let mut w = World::new(params());
    let (c, _) = pair(&mut w);
    // The attacker holds no ticket from the customer. It wants a payout
    // of the whole fund to itself.
    let thief = w.customer(7, 0);
    let loot = key(0xEE, 1);
    w.wallet(loot, thief.owner, MINT, 0);
    // The ticket the attacker wishes the customer had signed, signed with
    // the attacker's own key instead.
    let (mut forged, rand) = w.winner(&c, thief.owner, 1_000);
    let hash = forged.hash::<Sha2>();
    forged.creator_sig = sign(&thief.secret, &hash);
    let redeem = w.redeem_instruction(&forged, rand, loot);
    let pay = || payment(Instruction::Redeem(redeem));
    let honest_shape = SignatureCheck::canonical(c.creator, &hash, forged.creator_sig);
    let signer = thief.owner;
    let expect = |w: &mut World, instructions: Vec<TxInstruction>, index: usize, error: Error| {
        let failed = w
            .run(&Transaction::new(&[signer], instructions))
            .unwrap_err();
        assert_eq!((failed.index, failed.error), (index, error));
    };

    // Offsets that point into another instruction. The built-in program
    // verifies the attacker's own key, message, and signature, which sit
    // in instruction 0, while the data of instruction 1 shows the
    // creator's key and the ticket hash to anyone who reads it there.
    let attacker_data = TxInstruction::Other {
        program_id: key(0xEE, 2),
    };
    type Edit = fn(&mut SignatureCheck);
    let indirections: [Edit; 5] = [
        |check| check.signature_source = DataSource::Instruction(0),
        |check| check.public_key_source = DataSource::Instruction(0),
        |check| check.message_source = DataSource::Instruction(0),
        |check| {
            check.signature_source = DataSource::Instruction(0);
            check.public_key_source = DataSource::Instruction(0);
            check.message_source = DataSource::Instruction(0);
        },
        // Its own index written out, which the program does not accept
        // either.
        |check| check.public_key_source = DataSource::Instruction(1),
    ];
    for indirect in indirections {
        let mut check = honest_shape.clone();
        indirect(&mut check);
        expect(
            &mut w,
            vec![
                attacker_data.clone(),
                TxInstruction::SignatureCheck(check),
                pay(),
            ],
            2,
            Error::SignatureCheckIndirect,
        );
    }

    // A different key: a valid signature of the right hash, under the
    // attacker's key.
    let own_key = SignatureCheck::canonical(thief.creator, &hash, forged.creator_sig);
    expect(
        &mut w,
        vec![TxInstruction::SignatureCheck(own_key), pay()],
        1,
        Error::SignatureCheckKey,
    );

    // A different message: a valid signature by the real creator, of
    // something else it once signed. Here, another ticket's hash.
    let (old, _) = w.winner(&c, thief.owner, 1);
    expect(
        &mut w,
        vec![TxInstruction::SignatureCheck(check_for(&old)), pay()],
        1,
        Error::SignatureCheckMessage,
    );

    // The right key and message with a signature that is not the
    // creator's. The built-in program stops this one itself.
    expect(
        &mut w,
        vec![TxInstruction::SignatureCheck(honest_shape.clone()), pay()],
        0,
        Error::Ed25519Rejected,
    );

    // The same bytes addressed to a program that is not the built-in one,
    // which verifies nothing.
    let mut look_alike = honest_shape.clone();
    look_alike.program_id = key(0xEE, 3);
    expect(
        &mut w,
        vec![TxInstruction::SignatureCheck(look_alike.clone()), pay()],
        1,
        Error::SignatureCheckProgram,
    );

    // An instruction that says it checks no signatures, and so checks
    // none.
    let mut none = honest_shape.clone();
    none.signature_count = 0;
    expect(
        &mut w,
        vec![TxInstruction::SignatureCheck(none), pay()],
        1,
        Error::SignatureCheckCount,
    );

    // The wrong index. A genuine check of a genuine ticket is in the
    // transaction, but not where the redeem instruction must find it.
    let (real, real_rand) = w.winner(&c, thief.owner, 1_000);
    let real_redeem = w.redeem_instruction(&real, real_rand, loot);
    let real_check = || TxInstruction::SignatureCheck(check_for(&real));
    let real_pay = || payment(Instruction::Redeem(real_redeem));
    // A genuine check that says it covers two signatures is refused as
    // well: only the one form is accepted.
    let mut two = check_for(&real);
    two.signature_count = 2;
    expect(
        &mut w,
        vec![TxInstruction::SignatureCheck(two), real_pay()],
        1,
        Error::SignatureCheckCount,
    );
    // No instruction before it at all.
    expect(&mut w, vec![real_pay()], 0, Error::SignatureCheckMissing);
    // After it.
    expect(
        &mut w,
        vec![real_pay(), real_check()],
        0,
        Error::SignatureCheckMissing,
    );
    // Two before it, with something else between.
    expect(
        &mut w,
        vec![real_check(), attacker_data.clone(), real_pay()],
        2,
        Error::SignatureCheckMissing,
    );
    // Two before it, with a look-alike between.
    expect(
        &mut w,
        vec![
            real_check(),
            TxInstruction::SignatureCheck(look_alike),
            real_pay(),
        ],
        2,
        Error::SignatureCheckProgram,
    );
    // The preceding instruction is another redemption's check.
    expect(
        &mut w,
        vec![
            real_check(),
            TxInstruction::SignatureCheck(check_for(&old)),
            real_pay(),
        ],
        2,
        Error::SignatureCheckMessage,
    );
    // The preceding instruction is another payment instruction.
    expect(
        &mut w,
        vec![real_check(), real_pay(), pay()],
        2,
        Error::SignatureCheckMissing,
    );
    assert_eq!(w.fund_of(&c), 1_000);
    assert_eq!(w.ledger.balance(&loot), 0);

    // Where the instruction names its check, the same holds for every
    // index but the right one.
    let mut w = World::new(Params {
        signature_check_location: SignatureCheckLocation::NamedIndex,
        ..params()
    });
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 400);
    let (other, _) = w.winner(&c, s.key, 1);
    let instructions = |index: u16, w: &World| {
        let mut redeem = w.redeem_instruction(&ticket, rand, s.wallet);
        redeem.signature_check_index = Some(index);
        vec![
            TxInstruction::SignatureCheck(check_for(&other)),
            TxInstruction::SignatureCheck(check_for(&ticket)),
            payment(Instruction::Redeem(redeem)),
        ]
    };
    for (index, error) in [
        (0, Error::SignatureCheckMessage),
        (2, Error::SignatureCheckMissing),
        (3, Error::SignatureCheckMissing),
        (u16::MAX, Error::SignatureCheckMissing),
    ] {
        let tx = Transaction::new(&[s.key], instructions(index, &w));
        assert_eq!(w.redeem_with(&tx), Err(error), "index {index}");
    }
    let tx = Transaction::new(&[s.key], instructions(1, &w));
    assert_eq!(w.redeem_with(&tx).unwrap().paid, 400);
}

/// Redeems the same ticket twice; redeems after closing the receipt;
/// redeems a ticket made for another program address.
#[test]
fn replay() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);

    // Twice, in separate transactions and within one.
    let (ticket, rand) = w.ticket(&c, s.key, 100, u64::MAX, 50, 60);
    let tx = w.redeem_tx(&ticket, rand, s.wallet);
    let mut twice = tx.instructions.clone();
    twice.extend(tx.instructions.clone());
    let failed = w.run(&Transaction::new(&[s.key], twice)).unwrap_err();
    assert_eq!((failed.index, failed.error), (3, Error::AlreadyRedeemed));
    assert_eq!(w.fund_of(&c), 1_000);
    let hash = w.redeem_with(&tx).unwrap().ticket_hash;
    assert_eq!(w.redeem_with(&tx), Err(Error::AlreadyRedeemed));
    assert_eq!(w.fund_of(&c), 900);

    // To a different payout account, which changes nothing the hash
    // covers.
    let second_wallet = key(0xEE, 1);
    w.wallet(second_wallet, s.key, MINT, 0);
    assert_eq!(
        w.redeem(&ticket, rand, second_wallet),
        Err(Error::AlreadyRedeemed)
    );

    // After the receipt is closed. It can be closed only after expiry,
    // and after expiry the ticket is dead.
    assert_eq!(w.close_receipt(&hash, s.key), Err(Error::ReceiptNotExpired));
    w.advance(61);
    assert!(w.close_receipt(&hash, s.key).is_ok());
    assert_eq!(w.redeem_with(&tx), Err(Error::Expired));
    assert_eq!(w.fund_of(&c), 900);
    assert_eq!(w.ledger.audit().tickets[&hash].redemptions, 1);

    // A ticket made for another program address: the same customer has a
    // deposit under each of two deployments.
    let mut elsewhere = World::at([0xA2; 32], params());
    let (c2, s2) = pair(&mut elsewhere);
    assert_eq!((c2.creator, s2.key), (c.creator, s.key));
    let (foreign, rand) = elsewhere.winner(&c2, s2.key, 100);
    // Presented here with the signature the creator really made, the
    // check is of a hash this program does not compute.
    assert_eq!(
        w.redeem(&foreign, rand, s.wallet),
        Err(Error::SignatureCheckMessage)
    );
    // Presented with the hash this program does compute, the signature
    // does not verify.
    let redeem = w.redeem_instruction(&foreign, rand, s.wallet);
    let claimed = SignatureCheck::canonical(
        c.creator,
        &redeem.ticket_hash(w.ledger.program_id()),
        foreign.creator_sig,
    );
    let tx = Transaction::new(
        &[s.key],
        vec![
            TxInstruction::SignatureCheck(claimed),
            payment(Instruction::Redeem(redeem)),
        ],
    );
    assert_eq!(w.run(&tx).unwrap_err().error, Error::Ed25519Rejected);
    assert_eq!(w.fund_of(&c), 900);
    // It is good where it was made, once.
    assert!(elsewhere.redeem(&foreign, rand, s2.wallet).is_ok());
    assert_eq!(
        elsewhere.redeem(&foreign, rand, s2.wallet),
        Err(Error::AlreadyRedeemed)
    );
}

/// Requests withdrawal, then redeems before and after the unlock slot;
/// completes early; replaces a request to shorten the wait.
#[test]
fn withdrawal_racing() {
    let all = WithdrawalRequest::Named {
        fund: 1_000,
        escrow: 500,
    };
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    // The customer sees a winner coming and asks for everything back.
    assert_eq!(
        w.request(&c, c.owner, all),
        Ok(Outcome::WithdrawalRequested { unlock_slot: 100 })
    );
    // Completing early fails, up to and including the slot before the
    // unlock.
    for _ in 0..3 {
        assert_eq!(w.complete(&c, c.owner), Err(Error::WithdrawalLocked));
        w.advance(33);
    }
    assert_eq!(w.ledger.slot(), 99);
    assert_eq!(w.complete(&c, c.owner), Err(Error::WithdrawalLocked));
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (1_000, 500));

    // A redemption before the unlock slot is paid in full.
    let (before_unlock, rand) = w.ticket(&c, s.key, 300, u64::MAX, 5_000, 5_000);
    assert_eq!(w.redeem(&before_unlock, rand, s.wallet).unwrap().paid, 300);

    // A second request cannot shorten the wait. Where it is refused, the
    // first stands.
    let less = WithdrawalRequest::Named { fund: 1, escrow: 0 };
    assert_eq!(w.request(&c, c.owner, less), Err(Error::WithdrawalPending));
    assert_eq!(w.deposit(&c).pending.unwrap().unlock_slot, 100);

    // After the unlock slot but before the customer completes, a
    // redemption is still paid in full.
    w.advance(1);
    let (after_unlock, rand) = w.ticket(&c, s.key, 300, u64::MAX, 5_000, 5_000);
    assert_eq!(w.redeem(&after_unlock, rand, s.wallet).unwrap().paid, 300);

    // The customer completes and takes what is left.
    assert_eq!(
        w.complete(&c, c.owner),
        Ok(Outcome::WithdrawalCompleted {
            fund_amount: 400,
            escrow_amount: 500
        })
    );
    // A ticket redeemed after that finds nothing, and becomes a claim.
    // This is what the delay is for: the seller had a full delay's
    // notice, on-chain, that the deposit was going.
    let (late, rand) = w.ticket(&c, s.key, 300, u64::MAX, 5_000, 5_000);
    let r = w.redeem(&late, rand, s.wallet).unwrap();
    assert_eq!((r.paid, r.owed, r.burned), (0, 300, 0));

    // Where a second request replaces the first, the delay starts again,
    // so the replacement unlocks later and never sooner. Canceling and
    // asking again does no better.
    let mut w = World::new(Params {
        second_request: SecondRequest::ReplacesAndRestarts,
        ..params()
    });
    let (c, _) = pair(&mut w);
    w.request(&c, c.owner, all).unwrap();
    w.advance(99);
    assert_eq!(
        w.request(&c, c.owner, less),
        Ok(Outcome::WithdrawalRequested { unlock_slot: 199 })
    );
    w.advance(1);
    assert_eq!(w.complete(&c, c.owner), Err(Error::WithdrawalLocked));
    w.cancel(&c, c.owner).unwrap();
    assert_eq!(
        w.request(&c, c.owner, all),
        Ok(Outcome::WithdrawalRequested { unlock_slot: 200 })
    );
    w.advance(99);
    assert_eq!(w.complete(&c, c.owner), Err(Error::WithdrawalLocked));
    // Request and completion in one transaction do not help either.
    let deposit = w.deposit(&c);
    let complete = w.complete_instruction(&c, c.wallet);
    let tx = Transaction::new(
        &[c.owner],
        vec![
            payment(Instruction::RequestWithdrawal(RequestWithdrawal {
                creator: c.creator,
                deposit: deposit.address,
                request: all,
            })),
            payment(Instruction::CompleteWithdrawal(complete)),
        ],
    );
    assert_eq!(w.run(&tx).unwrap_err().error, Error::WithdrawalLocked);
    assert_eq!(w.deposit(&c).pending.unwrap().unlock_slot, 200);
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (1_000, 500));
}

/// The customer issues itself a certain winner to empty its own fund ahead
/// of a seller. The seller's later redemption must then burn the escrow.
#[test]
fn self_redemption() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    // The seller holds a winner for 600.
    let (sellers, sellers_rand) = w.winner(&c, s.key, 600);
    // The customer gets in first with a ticket to itself for the lot.
    let (own, own_rand) = w.winner(&c, c.owner, 1_000);
    let r = w.redeem(&own, own_rand, c.wallet).unwrap();
    assert_eq!((r.paid, r.slashed), (1_000, false));
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (0, 500));

    let r = w.redeem(&sellers, sellers_rand, s.wallet).unwrap();
    assert_eq!((r.paid, r.owed), (0, 600));
    assert_eq!((r.slashed, r.burned), (true, 500));
    assert_eq!(w.escrow_of(&c), 0);
    assert_eq!(w.ledger.burned(&MINT), 500);
    assert_eq!(w.deposit(&c).claims, 600);
    // The customer holds its 1,000 again and has lost the 500 of escrow.
    // It avoided paying 600, so the escrow must exceed what a customer
    // can dodge this way for the penalty to bite. The seller's check of
    // the deposit (Appendix D.5) is where that is enforced.
    assert_eq!(w.ledger.balance(&c.wallet), 1_000);
}

/// Passes another deposit's fund or escrow, a token account of the wrong
/// mint, a look-alike token program, a deposit record at the wrong
/// address.
#[test]
fn account_substitution() {
    let mut w = World::new(Params {
        payout_destination: PayoutDestination::AnyOfMint,
        ..params()
    });
    // The attacker is a customer with a nearly empty deposit, redeeming
    // its own ticket and trying to have a rich deposit pay it.
    let rich = w.opened(1, 100_000, 50_000, 0);
    let poor = w.opened(2, 1, 1, 0);
    let rich_deposit = w.deposit(&rich);
    let poor_deposit = w.deposit(&poor);
    let wrong_mint = key(0xEE, 1);
    w.wallet(wrong_mint, poor.owner, OTHER_MINT, 0);
    let (ticket, rand) = w.winner(&poor, poor.owner, 50_000);
    let good = w.redeem_instruction(&ticket, rand, poor.wallet);

    type Edit = Box<dyn Fn(&mut crate::instruction::Redeem)>;
    let cases: Vec<(Edit, Error)> = vec![
        (
            Box::new(move |r| r.fund = rich_deposit.fund),
            Error::FundAddress,
        ),
        (
            Box::new(move |r| r.escrow = rich_deposit.escrow),
            Error::EscrowAddress,
        ),
        (
            Box::new(move |r| r.fund = poor_deposit.escrow),
            Error::FundAddress,
        ),
        (
            Box::new(move |r| r.escrow = poor_deposit.fund),
            Error::EscrowAddress,
        ),
        (
            Box::new(move |r| r.deposit = rich_deposit.address),
            Error::DepositAddress,
        ),
        (
            Box::new(move |r| {
                r.deposit = rich_deposit.address;
                r.fund = rich_deposit.fund;
                r.escrow = rich_deposit.escrow;
            }),
            Error::DepositAddress,
        ),
        (
            Box::new(move |r| r.payout_account = wrong_mint),
            Error::PayoutAccountMint,
        ),
        (
            Box::new(move |r| r.payout_account = poor_deposit.fund),
            Error::PayoutAccountIsDepositAccount,
        ),
        (
            Box::new(move |r| r.payout_account = poor_deposit.escrow),
            Error::PayoutAccountIsDepositAccount,
        ),
        (
            Box::new(|r| r.token_program = key(0xEE, 2)),
            Error::TokenProgram,
        ),
        (
            Box::new(|r| r.token_program = ED25519_PROGRAM),
            Error::TokenProgram,
        ),
        (Box::new(|r| r.receipt[0] ^= 1), Error::ReceiptAddress),
    ];
    for (edit, error) in cases {
        let mut redeem = good;
        edit(&mut redeem);
        assert_eq!(w.redeem_with(&redeem_tx_with(&ticket, redeem)), Err(error));
    }
    // Naming the rich customer as creator as well makes the accounts
    // consistent and the signature wrong.
    let mut redeem = good;
    redeem.creator = rich.creator;
    redeem.deposit = rich_deposit.address;
    redeem.fund = rich_deposit.fund;
    redeem.escrow = rich_deposit.escrow;
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::SignatureCheckKey)
    );
    assert_eq!(
        (w.fund_of(&rich), w.escrow_of(&rich)),
        (100_000, 50_000),
        "the rich deposit is untouched"
    );

    // The same substitutions in a withdrawal.
    let everything = WithdrawalRequest::Named {
        fund: u64::MAX,
        escrow: u64::MAX,
    };
    w.request(&poor, poor.owner, everything).unwrap();
    w.advance(100);
    let good = w.complete_instruction(&poor, poor.wallet);
    type CompleteEdit = Box<dyn Fn(&mut crate::instruction::CompleteWithdrawal)>;
    let cases: Vec<(CompleteEdit, Error)> = vec![
        (
            Box::new(move |a| a.fund = rich_deposit.fund),
            Error::FundAddress,
        ),
        (
            Box::new(move |a| a.escrow = rich_deposit.escrow),
            Error::EscrowAddress,
        ),
        (
            Box::new(move |a| a.deposit = rich_deposit.address),
            Error::DepositAddress,
        ),
        (
            Box::new(move |a| {
                a.creator = rich.creator;
                a.deposit = rich_deposit.address;
                a.fund = rich_deposit.fund;
                a.escrow = rich_deposit.escrow;
            }),
            Error::MissingOwnerSignature,
        ),
        (
            Box::new(move |a| a.destination = wrong_mint),
            Error::DestinationMint,
        ),
        (
            Box::new(|a| a.token_program = key(0xEE, 2)),
            Error::TokenProgram,
        ),
    ];
    for (edit, error) in cases {
        let mut complete = good;
        edit(&mut complete);
        assert_eq!(
            w.pay(&[poor.owner], Instruction::CompleteWithdrawal(complete)),
            Err(error)
        );
    }

    // And in a settlement: a claim on the poor deposit cannot be paid
    // from the rich one, or to another account.
    let r = w.redeem(&ticket, rand, poor.wallet).unwrap();
    assert_eq!((r.paid, r.owed), (1, 49_999));
    let good = w.settle_instruction(&r.ticket_hash);
    type SettleEdit = Box<dyn Fn(&mut crate::instruction::SettleClaim)>;
    let cases: Vec<(SettleEdit, Error)> = vec![
        (
            Box::new(move |a| a.fund = rich_deposit.fund),
            Error::FundAddress,
        ),
        (
            Box::new(move |a| a.deposit = rich_deposit.address),
            Error::DepositAddress,
        ),
        (
            Box::new(move |a| {
                a.creator = rich.creator;
                a.deposit = rich_deposit.address;
                a.fund = rich_deposit.fund;
            }),
            Error::ReceiptDeposit,
        ),
        (
            Box::new(|a| a.token_program = key(0xEE, 2)),
            Error::TokenProgram,
        ),
    ];
    for (edit, error) in cases {
        let mut settle = good;
        edit(&mut settle);
        assert_eq!(w.pay(&[], Instruction::SettleClaim(settle)), Err(error));
    }
    assert_eq!((w.fund_of(&rich), w.escrow_of(&rich)), (100_000, 50_000));
}

/// Face value and thresholds at zero and at the maximum; decay shifts at
/// and beyond 64 intervals; expiry before decay start.
#[test]
fn arithmetic() {
    // A decay interval of one slot, so that halvings can be counted in
    // slots.
    let fast = Params {
        decay_interval: 1,
        ..params()
    };
    let mut w = World::new(fast);
    let (c, s) = pair(&mut w);

    // Face value zero: a valid redemption that pays nothing, burns
    // nothing, and owes nothing.
    let (ticket, rand) = w.ticket(&c, s.key, 0, u64::MAX, 1_000, 1_000);
    let r = w.redeem(&ticket, rand, s.wallet).unwrap();
    assert_eq!((r.payout, r.paid, r.owed, r.slashed), (0, 0, 0, false));

    // Threshold zero: wins only if eight bytes of a hash are all zero.
    let (ticket, rand) = w.ticket(&c, s.key, 10, 0, 1_000, 1_000);
    assert_eq!(w.redeem(&ticket, rand, s.wallet), Err(Error::NotAWinner));

    // Expiry before decay start: full value until expiry, then nothing.
    let (early, rand1) = w.ticket(&c, s.key, 10, u64::MAX, 1_000, 5);
    let (early2, rand2) = w.ticket(&c, s.key, 10, u64::MAX, u64::MAX, 5);
    w.advance(5);
    assert_eq!(w.redeem(&early, rand1, s.wallet).unwrap().payout, 10);
    w.advance(1);
    assert_eq!(w.redeem(&early2, rand2, s.wallet), Err(Error::Expired));

    // Decay start and expiry at the maximum.
    let (ticket, rand) = w.ticket(&c, s.key, 10, u64::MAX, u64::MAX, u64::MAX);
    assert_eq!(w.redeem(&ticket, rand, s.wallet).unwrap().payout, 10);

    // Face value at the maximum against a small fund: the claim is the
    // difference, exactly.
    let fund = w.fund_of(&c);
    let (ticket, rand) = w.ticket(&c, s.key, u64::MAX, u64::MAX, 1_000, 1_000);
    let r = w.redeem(&ticket, rand, s.wallet).unwrap();
    assert_eq!(
        (r.payout, r.paid, r.owed),
        (u64::MAX, fund, u64::MAX - fund)
    );
    assert_eq!(r.burned, 500);
    // A second such claim would overflow the deposit's total, and is
    // refused.
    let (ticket, rand) = w.ticket(&c, s.key, u64::MAX, u64::MAX, 1_000, 1_000);
    assert_eq!(
        w.redeem(&ticket, rand, s.wallet),
        Err(Error::ClaimsOverflow)
    );

    // Decay shifts at 62, 63, 64, 65, and far beyond 64 intervals, with
    // the largest face value. Each is checked against `fsp-wire`.
    let start = 10;
    for halvings in [0, 1, 62, 63, 64, 65, 200, 100_000] {
        let mut w = World::new(fast);
        let c = w.opened(1, 0, 0, 0);
        let s = w.seller(1);
        let (ticket, rand) = w.ticket(&c, s.key, u64::MAX, u64::MAX, start, u64::MAX);
        w.advance(start + halvings);
        let r = w.redeem(&ticket, rand, s.wallet).unwrap();
        let expected = if halvings >= 64 {
            0
        } else {
            u64::MAX >> halvings
        };
        assert_eq!(r.payout, expected, "{halvings} halvings");
        assert_eq!(r.payout, payout_at(u64::MAX, start, 1, w.ledger.slot()));
        // The fund is empty, so all of it is owed. A payout of zero is
        // covered by an empty fund and is not a slash.
        assert_eq!((r.paid, r.owed, r.slashed), (0, expected, expected > 0));
    }

    // A floor on the number of halvings, at its edges.
    for (most, slot_past_start, payout) in [
        (0, 500, 1_024),
        (3, 2, 256),
        (3, 3, 128),
        (3, 500, 128),
        (64, 500, 0),
        (u32::MAX, 500, 0),
    ] {
        let mut w = World::new(Params {
            decay_floor: DecayFloor::AfterHalvings(most),
            ..fast
        });
        let (c, s) = pair(&mut w);
        let (ticket, rand) = w.ticket(&c, s.key, 1_024, u64::MAX, 10, u64::MAX);
        w.advance(10 + slot_past_start);
        let r = w.redeem(&ticket, rand, s.wallet).unwrap();
        assert_eq!(r.payout, payout, "floor after {most} halvings");
    }

    // A decay interval of zero means no decay.
    let mut w = World::new(Params {
        decay_interval: 0,
        ..params()
    });
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.ticket(&c, s.key, 10, u64::MAX, 0, u64::MAX);
    w.advance(u64::MAX);
    assert_eq!(w.redeem(&ticket, rand, s.wallet).unwrap().payout, 10);
    // At the last slot there is, a withdrawal request cannot be given an
    // unlock slot.
    let all = WithdrawalRequest::Named { fund: 1, escrow: 1 };
    assert_eq!(w.request(&c, c.owner, all), Err(Error::SlotOverflow));
}

/// Closes a receipt or a deposit and reuses it within the same
/// transaction.
#[test]
fn account_revival() {
    let mut w = World::new(Params {
        deposit_close: true,
        ..params()
    });
    let (c, s) = pair(&mut w);

    // Close a receipt and redeem the same ticket again at once.
    let (ticket, rand) = w.ticket(&c, s.key, 100, u64::MAX, 50, 60);
    let redeem_tx = w.redeem_tx(&ticket, rand, s.wallet);
    let hash = w.redeem_with(&redeem_tx).unwrap().ticket_hash;
    let close = w.close_receipt_instruction(&hash);
    let mut instructions = vec![payment(Instruction::CloseReceipt(close))];
    instructions.extend(redeem_tx.instructions.clone());
    let revive = Transaction::new(&[s.key], instructions);
    // Before expiry the close fails. After it the redemption does.
    let failed = w.run(&revive).unwrap_err();
    assert_eq!((failed.index, failed.error), (0, Error::ReceiptNotExpired));
    w.advance(61);
    let failed = w.run(&revive).unwrap_err();
    assert_eq!((failed.index, failed.error), (2, Error::Expired));
    // The failed transaction did not close the receipt either.
    assert!(w.ledger.receipt(&hash).is_some());
    assert_eq!(w.fund_of(&c), 900);

    // Close a deposit and go on using it in the same transaction.
    let empty = w.opened(2, 0, 0, 10);
    let deposit = w.deposit(&empty);
    let close = payment(Instruction::CloseDeposit(CloseDeposit {
        creator: empty.creator,
        deposit: deposit.address,
        rent_to: empty.owner,
    }));
    let (ticket, rand) = w.winner(&empty, s.key, 5);
    let uses: Vec<(Vec<TxInstruction>, Error)> = vec![
        // Send tokens to the closed fund.
        (
            vec![TxInstruction::TokenTransfer {
                from: empty.wallet,
                to: deposit.fund,
                amount: 10,
            }],
            Error::TokenAccountNotFound,
        ),
        // Redeem against it.
        (
            w.redeem_tx(&ticket, rand, s.wallet).instructions,
            Error::DepositNotFound,
        ),
        // Ask to withdraw from it.
        (
            vec![payment(Instruction::RequestWithdrawal(RequestWithdrawal {
                creator: empty.creator,
                deposit: deposit.address,
                request: WithdrawalRequest::Named { fund: 1, escrow: 0 },
            }))],
            Error::DepositNotFound,
        ),
        // Close it a second time for a second storage deposit.
        (vec![close.clone()], Error::DepositNotFound),
    ];
    for (rest, error) in uses {
        let mut instructions = vec![close.clone()];
        instructions.extend(rest);
        let tx = Transaction::new(&[empty.owner, s.key], instructions);
        assert_eq!(w.run(&tx).unwrap_err().error, error);
        assert!(w.ledger.deposit(&empty.creator).is_some(), "rolled back");
    }

    // Closing and opening again in one transaction is allowed, with both
    // signatures as for any opening, and gives a deposit with nothing
    // carried over. Without the creator's signature it is refused.
    let open = payment(Instruction::OpenDeposit(w.open_instruction(&empty)));
    let reopen = vec![close.clone(), open];
    let tx = Transaction::new(&[empty.owner], reopen.clone());
    assert_eq!(
        w.run(&tx).unwrap_err().error,
        Error::MissingCreatorSignature
    );
    let lamports = w.ledger.lamports(&empty.owner);
    assert!(
        w.run(&Transaction::new(&[empty.owner, empty.creator], reopen))
            .is_ok()
    );
    let reopened = w.deposit(&empty);
    assert_eq!((reopened.claims, reopened.pending), (0, None));
    assert_eq!((w.fund_of(&empty), w.escrow_of(&empty)), (0, 0));
    assert_eq!(w.ledger.lamports(&empty.owner), lamports);

    // A ticket redeemed against the first deposit cannot be redeemed
    // against its successor.
    w.fund(&empty, 10, 0);
    let (ticket, rand) = w.winner(&empty, s.key, 5);
    assert!(w.redeem(&ticket, rand, s.wallet).is_ok());
    let complete_all = WithdrawalRequest::Named { fund: 5, escrow: 0 };
    w.request(&empty, empty.owner, complete_all).unwrap();
    w.advance(100);
    w.complete(&empty, empty.owner).unwrap();
    w.close_deposit(&empty, empty.owner).unwrap();
    w.open(&empty).unwrap();
    w.fund(&empty, 5, 0);
    assert_eq!(
        w.redeem(&ticket, rand, s.wallet),
        Err(Error::AlreadyRedeemed)
    );
}

/// Batches sized to run out of compute partway, confirming all-or-nothing
/// behavior.
///
/// The model cannot measure compute. It charges a fixed stand-in amount
/// per program instruction, which is enough to make a batch fail partway
/// and to confirm that nothing of it remains.
#[test]
fn compute_exhaustion() {
    let mut w = World::new(Params {
        compute_units_per_instruction: 70_000,
        ..params()
    });
    let (c, s) = pair(&mut w);
    let mut instructions = Vec::new();
    let mut tickets = Vec::new();
    for _ in 0..4 {
        let (ticket, rand) = w.winner(&c, s.key, 100);
        instructions.extend(w.redeem_tx(&ticket, rand, s.wallet).instructions);
        tickets.push((ticket, rand));
    }
    let mut batch = Transaction::new(&[s.key], instructions);
    // Room for two redemptions, and for most of a third.
    batch.compute_limit = 200_000;
    let before = w.ledger.clone();
    let failed = w.run(&batch).unwrap_err();
    assert_eq!((failed.index, failed.error), (5, Error::ComputeExhausted));
    assert!(w.ledger == before);
    assert_eq!(w.ledger.receipts().len(), 0);
    assert_eq!(w.ledger.balance(&s.wallet), 0);
    assert_eq!(w.fund_of(&c), 1_000);
    // No ticket of the failed batch was used up.
    batch.compute_limit = 280_000;
    assert_eq!(w.run(&batch).unwrap().len(), 8);
    assert_eq!(w.ledger.balance(&s.wallet), 400);
    for (ticket, rand) in tickets {
        assert_eq!(
            w.redeem(&ticket, rand, s.wallet),
            Err(Error::AlreadyRedeemed)
        );
    }
}

/// Redemption signed by someone other than the recipient; withdrawal or
/// closing signed by the ticket key; a deposit opened with only one of
/// the two signatures.
#[test]
fn wrong_signer() {
    let mut w = World::new(Params {
        deposit_close: true,
        ..params()
    });
    let (c, s) = pair(&mut w);
    let thief = w.seller(2);

    // Redemption by someone who is not the recipient, with the
    // recipient's ticket and random value in hand.
    let (ticket, rand) = w.winner(&c, s.key, 100);
    for signer in [thief.key, c.creator, c.owner] {
        let mut tx = w.redeem_tx(&ticket, rand, s.wallet);
        tx.signers = [signer].into();
        assert_eq!(w.redeem_with(&tx), Err(Error::MissingRecipientSignature));
    }
    // Naming itself as recipient lets the thief sign, and changes the
    // hash, so the creator's signature no longer covers it.
    let mut redeem = w.redeem_instruction(&ticket, rand, thief.wallet);
    redeem.recipient = thief.key;
    redeem.receipt = crate::instruction::receipt_address(
        w.ledger.program_id(),
        &redeem.ticket_hash(w.ledger.program_id()),
    );
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::SignatureCheckMessage)
    );

    // Withdrawal and closing by the ticket key, or by anyone else.
    let some = WithdrawalRequest::Named { fund: 1, escrow: 1 };
    for signer in [c.creator, thief.key, w.deposit(&c).address] {
        assert_eq!(
            w.request(&c, signer, some),
            Err(Error::MissingOwnerSignature)
        );
    }
    w.request(&c, c.owner, some).unwrap();
    w.advance(100);
    for signer in [c.creator, thief.key] {
        assert_eq!(w.cancel(&c, signer), Err(Error::MissingOwnerSignature));
        assert_eq!(w.complete(&c, signer), Err(Error::MissingOwnerSignature));
        let complete = w.complete_instruction(&c, thief.wallet);
        assert_eq!(
            w.pay(&[signer], Instruction::CompleteWithdrawal(complete)),
            Err(Error::MissingOwnerSignature)
        );
    }
    let empty = w.opened(3, 0, 0, 0);
    for signer in [empty.creator, thief.key] {
        assert_eq!(
            w.close_deposit(&empty, signer),
            Err(Error::MissingOwnerSignature)
        );
    }
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (1_000, 500));

    // A deposit opened with only one of the two signatures.
    let new = w.customer(4, 0);
    let mut open = w.open_instruction(&new);
    assert_eq!(
        w.pay(&[new.owner], Instruction::OpenDeposit(open)),
        Err(Error::MissingCreatorSignature)
    );
    open.payer = new.creator;
    assert_eq!(
        w.pay(&[new.creator], Instruction::OpenDeposit(open)),
        Err(Error::MissingOwnerSignature)
    );
    assert_eq!(
        w.pay(&[], Instruction::OpenDeposit(open)),
        Err(Error::MissingCreatorSignature)
    );
    assert!(w.ledger.deposit(&new.creator).is_none());
}

/// Opens a deposit for a creator key the attacker does not hold, naming
/// itself owner.
#[test]
fn deposit_squatting() {
    let mut w = World::new(params());
    let victim = w.customer(1, 1_500);
    let squatter = w.customer(2, 0);
    let program: Key = *w.ledger.program_id();
    let squat = OpenDeposit::new(
        &program,
        victim.creator,
        squatter.owner,
        MINT,
        squatter.owner,
    );
    // Every set of signatures the squatter can produce.
    for signers in [
        vec![squatter.owner],
        vec![squatter.owner, squatter.creator],
        vec![squatter.owner, deposit_address(&program, &victim.creator)],
    ] {
        assert_eq!(
            w.pay(&signers, Instruction::OpenDeposit(squat)),
            Err(Error::MissingCreatorSignature)
        );
    }
    assert!(w.ledger.deposit(&victim.creator).is_none());

    // The victim opens its deposit unhindered, and the squatter then
    // cannot open over it or withdraw from it.
    w.open(&victim).unwrap();
    w.fund(&victim, 1_000, 500);
    assert_eq!(w.deposit(&victim).owner, victim.owner);
    let request = WithdrawalRequest::Named {
        fund: 1_000,
        escrow: 500,
    };
    assert_eq!(
        w.request(&victim, squatter.owner, request),
        Err(Error::MissingOwnerSignature)
    );
    // Even with the creator's signature, an existing deposit is not
    // replaced, so its owner cannot be changed.
    assert_eq!(
        w.pay(
            &[victim.creator, squatter.owner],
            Instruction::OpenDeposit(squat)
        ),
        Err(Error::DepositExists)
    );
    assert_eq!(w.deposit(&victim).owner, victim.owner);
}

/// Issues a certain winner for the whole fund to the thief's own account.
/// The fund is lost, as Appendix D.7 states. The test confirms that the
/// escrow cannot be taken and that no withdrawal is possible.
#[test]
fn stolen_ticket_key() {
    let mut w = World::new(Params {
        deposit_close: true,
        ..params()
    });
    let c = w.opened(1, 1_000, 500, 0);
    let thief = w.seller(9);
    // The thief holds `c.secret` and so can sign tickets, and can sign
    // transactions as the creator key.
    let (ticket, rand) = w.winner(&c, thief.key, 1_000);
    let r = w.redeem(&ticket, rand, thief.wallet).unwrap();
    assert_eq!((r.paid, r.slashed), (1_000, false));
    assert_eq!(w.ledger.balance(&thief.wallet), 1_000);
    // The fund is lost. The escrow is where it was.
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (0, 500));

    // No withdrawal, cancel, completion, or close with the ticket key.
    let all = WithdrawalRequest::Named {
        fund: 0,
        escrow: 500,
    };
    assert_eq!(
        w.request(&c, c.creator, all),
        Err(Error::MissingOwnerSignature)
    );
    // Not even of a request the owner made.
    w.request(&c, c.owner, all).unwrap();
    w.advance(100);
    let complete = w.complete_instruction(&c, thief.wallet);
    assert_eq!(
        w.pay(
            &[c.creator, thief.key],
            Instruction::CompleteWithdrawal(complete)
        ),
        Err(Error::MissingOwnerSignature)
    );
    assert_eq!(
        w.close_deposit(&c, c.creator),
        Err(Error::MissingOwnerSignature)
    );
    // It cannot reopen the deposit under an owner key of its own.
    let reopen = OpenDeposit::new(w.ledger.program_id(), c.creator, thief.key, MINT, thief.key);
    assert_eq!(
        w.pay(&[c.creator, thief.key], Instruction::OpenDeposit(reopen)),
        Err(Error::DepositExists)
    );
    // An ordinary transfer out of the escrow is not possible for anyone.
    let escrow = w.deposit(&c).escrow;
    assert_eq!(
        w.transfer(c.creator, escrow, thief.wallet, 500),
        Err(Error::ProgramControlledAccount)
    );
    // Naming the escrow as the fund, to be paid from it.
    let (ticket, rand) = w.winner(&c, thief.key, 500);
    let mut redeem = w.redeem_instruction(&ticket, rand, thief.wallet);
    redeem.fund = escrow;
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::FundAddress)
    );
    assert_eq!(w.escrow_of(&c), 500);
    assert_eq!(w.ledger.balance(&thief.wallet), 1_000);

    // What the thief can do is destroy the escrow, by redeeming a ticket
    // the empty fund cannot cover. It gets none of it.
    let r = w.redeem(&ticket, rand, thief.wallet).unwrap();
    assert_eq!((r.paid, r.owed, r.burned), (0, 500, 500));
    assert_eq!(w.escrow_of(&c), 0);
    assert_eq!(w.ledger.burned(&MINT), 500);
    assert_eq!(w.ledger.balance(&thief.wallet), 1_000);
    // And the claim it has made for itself now blocks the owner's
    // withdrawal until someone pays it.
    assert_eq!(w.complete(&c, c.owner), Err(Error::ClaimsOutstanding));
}

/// Settles a claim twice, settles to an account other than the recorded
/// one, settles more than is owed, closes a receipt with an amount still
/// owed, withdraws or closes a deposit with claims outstanding, redeems
/// after a slash with the escrow empty.
#[test]
fn claim_abuse() {
    let mut w = World::new(Params {
        deposit_close: true,
        ..params()
    });
    let (c, s, hash) = w.slashed();
    assert_eq!(w.deposit(&c).claims, 50);

    // Withdraw or close with the claim outstanding, however long the
    // customer waits.
    let all = WithdrawalRequest::Named {
        fund: u64::MAX,
        escrow: u64::MAX,
    };
    w.request(&c, c.owner, all).unwrap();
    w.advance(10_000);
    assert_eq!(w.complete(&c, c.owner), Err(Error::ClaimsOutstanding));
    assert_eq!(w.close_deposit(&c, c.owner), Err(Error::ClaimsOutstanding));
    // Close the receipt with the amount still owed, which would erase the
    // debt.
    assert_eq!(w.close_receipt(&hash, s.key), Err(Error::ReceiptOwed));

    // Redeem after the slash, with the escrow empty: paid as far as the
    // fund allows, the rest a second claim, nothing to burn.
    w.fund(&c, 10, 0);
    let (second, rand) = w.winner(&c, s.key, 40);
    let r = w.redeem(&second, rand, s.wallet).unwrap();
    assert_eq!((r.paid, r.owed, r.slashed, r.burned), (10, 30, true, 0));
    assert_eq!(w.deposit(&c).claims, 80);

    // Settle to an account other than the recorded one: the customer
    // tries to pay its debt to itself.
    w.fund(&c, 500, 0);
    let mut diverted = w.settle_instruction(&hash);
    diverted.payout_account = c.wallet;
    assert_eq!(
        w.pay(&[c.owner], Instruction::SettleClaim(diverted)),
        Err(Error::PayoutAccountMismatch)
    );

    // Settle: exactly what is owed moves, though the fund holds ten times
    // as much.
    let seller_before = w.ledger.balance(&s.wallet);
    assert_eq!(
        w.settle(&hash),
        Ok(Outcome::ClaimSettled {
            paid: 50,
            still_owed: 0
        })
    );
    // Settle twice.
    assert_eq!(w.settle(&hash), Err(Error::NothingOwed));
    assert_eq!(w.ledger.balance(&s.wallet), seller_before + 50);
    assert_eq!((w.fund_of(&c), w.deposit(&c).claims), (450, 30));

    // Settling one claim does not release the deposit while another
    // stands.
    assert_eq!(w.complete(&c, c.owner), Err(Error::ClaimsOutstanding));
    // Twice within one transaction.
    let settle = payment(Instruction::SettleClaim(
        w.settle_instruction(&r.ticket_hash),
    ));
    let failed = w
        .run(&Transaction::new(&[], vec![settle.clone(), settle.clone()]))
        .unwrap_err();
    assert_eq!((failed.index, failed.error), (1, Error::NothingOwed));
    assert_eq!(w.deposit(&c).claims, 30);
    assert!(w.run(&Transaction::new(&[], vec![settle])).is_ok());
    assert_eq!((w.fund_of(&c), w.deposit(&c).claims), (420, 0));

    // With every claim paid the deposit is the customer's again.
    assert_eq!(
        w.complete(&c, c.owner),
        Ok(Outcome::WithdrawalCompleted {
            fund_amount: 420,
            escrow_amount: 0
        })
    );
    assert!(w.close_receipt(&hash, s.key).is_ok());
    assert!(w.close_deposit(&c, c.owner).is_ok());
}

/// The customer overspends, then tries every route to get escrow tokens
/// back: a self-issued ticket, a self-issued claim, a withdrawal.
#[test]
fn penalty_recovery() {
    for destination in [
        PayoutDestination::RecipientOwned,
        PayoutDestination::AnyOfMint,
    ] {
        let mut w = World::new(Params {
            payout_destination: destination,
            deposit_close: true,
            ..params()
        });
        // 1,000 in the fund, 500 in escrow, 2,000 kept back.
        let c = w.opened(1, 1_000, 500, 2_000);
        let s = w.seller(1);
        let everything_the_customer_has =
            |w: &World| w.ledger.balance(&c.wallet) + w.fund_of(&c) + w.escrow_of(&c);
        assert_eq!(everything_the_customer_has(&w), 3_500);

        // Route 1, a withdrawal: ask for the escrow back before
        // overspending, hoping the request outruns the slash.
        let escrow_back = WithdrawalRequest::Named {
            fund: 0,
            escrow: 500,
        };
        w.request(&c, c.owner, escrow_back).unwrap();
        w.advance(99);

        // The overspend: two sellers' worth of winners against one fund.
        let (first, rand1) = w.winner(&c, s.key, 800);
        let (second, rand2) = w.winner(&c, s.key, 800);
        assert_eq!(w.redeem(&first, rand1, s.wallet).unwrap().paid, 800);
        let r = w.redeem(&second, rand2, s.wallet).unwrap();
        assert_eq!((r.paid, r.owed, r.burned), (200, 600, 500));
        assert_eq!(w.ledger.burned(&MINT), 500);
        assert_eq!(everything_the_customer_has(&w), 2_000);

        // The request unlocks. There is a claim, so it cannot complete,
        // and there is no escrow left for it to move.
        w.advance(1);
        assert_eq!(w.complete(&c, c.owner), Err(Error::ClaimsOutstanding));

        // Route 2, a self-issued ticket for the amount of the escrow. It
        // can only be paid from the fund, with tokens the customer puts
        // there, and those come back less nothing and plus nothing.
        let (own, own_rand) = w.winner(&c, c.owner, 500);
        let own_hash = w.redeem(&own, own_rand, c.wallet).unwrap().ticket_hash;
        assert_eq!(everything_the_customer_has(&w), 2_000);
        // Naming the escrow as the account to be paid from, or as the
        // account to be paid, is refused.
        let (own2, own2_rand) = w.winner(&c, c.owner, 500);
        let deposit = w.deposit(&c);
        let mut redeem = w.redeem_instruction(&own2, own2_rand, c.wallet);
        redeem.fund = deposit.escrow;
        assert_eq!(
            w.redeem_with(&redeem_tx_with(&own2, redeem)),
            Err(Error::FundAddress)
        );
        assert_eq!(
            w.redeem(&own2, own2_rand, deposit.escrow),
            Err(Error::PayoutAccountIsDepositAccount)
        );

        // Route 3, a self-issued claim: the ticket above left a claim of
        // 500 in the customer's own favor. Refill the escrow and see
        // whether settling the claim draws on it.
        assert_eq!(w.ledger.receipt(&own_hash).unwrap().owed, 500);
        w.fund(&c, 0, 500);
        assert_eq!(w.settle(&own_hash), Err(Error::FundEmpty));
        assert_eq!(w.escrow_of(&c), 500);
        // A further self-issued winner now burns the refilled escrow too.
        let (own3, own3_rand) = w.winner(&c, c.owner, 1);
        let r = w.redeem(&own3, own3_rand, c.wallet).unwrap();
        assert_eq!((r.paid, r.burned), (0, 500));
        assert_eq!(w.ledger.burned(&MINT), 1_000);
        assert_eq!(everything_the_customer_has(&w), 1_500);

        // The only way out is to pay every claim, the seller's included,
        // out of the customer's own pocket.
        w.fund(&c, 1_101, 0);
        for hash in [own_hash, r.ticket_hash, second.hash::<Sha2>()] {
            w.settle(&hash).unwrap();
        }
        assert_eq!(w.deposit(&c).claims, 0);
        assert_eq!(
            w.complete(&c, c.owner),
            Ok(Outcome::WithdrawalCompleted {
                fund_amount: 0,
                escrow_amount: 0
            })
        );
        // The seller has been paid in full for both tickets. The customer
        // is out exactly that and every token it ever put in escrow.
        assert_eq!(w.ledger.balance(&s.wallet), 1_600);
        assert_eq!(everything_the_customer_has(&w), 3_500 - 1_600 - 1_000);
        assert_eq!(w.ledger.burned(&MINT), 1_000);
    }
}
