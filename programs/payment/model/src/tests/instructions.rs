//! One test per accepted case and per rejected case of every instruction.

use fsp_wire::hash::Sha2;

use super::support::{
    Customer, LAMPORTS, MINT, OTHER_MINT, World, check_for, key, params, redeem_tx_with, sign,
};
use crate::error::Error;
use crate::instruction::{
    CloseDeposit, DataSource, ED25519_PROGRAM, Instruction, Key, NEWER_TOKEN_PROGRAM, Outcome,
    RequestWithdrawal, TOKEN_PROGRAM, Transaction, TxInstruction, WRAPPED_SOL_MINT,
    WithdrawalRequest, deposit_address, receipt_address,
};
use crate::ledger::{AssumeValid, inspect_signature_check};
use crate::params::{
    DecayFloor, Params, PayoutDestination, ReceiptCloser, SecondRequest, SignatureCheckLocation,
    TokenPrograms, WithdrawalAmounts,
};

const SOME: WithdrawalRequest = WithdrawalRequest::Named {
    fund: 40,
    escrow: 10,
};

// -------------------------------------------------------------------
// Opening and funding a deposit.
// -------------------------------------------------------------------

#[test]
fn open_accepted_with_both_signatures() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    assert_eq!(w.open(&c), Ok(Outcome::DepositOpened));
    let deposit = w.deposit(&c);
    assert_eq!((deposit.owner, deposit.mint), (c.owner, MINT));
    assert_eq!((deposit.claims, deposit.pending), (0, None));
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (0, 0));
    assert_eq!(
        w.ledger.lamports(&c.owner),
        LAMPORTS - w.ledger.params().deposit_rent
    );
}

#[test]
fn open_accepted_when_one_key_is_both_creator_and_owner() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let mut open = w.open_instruction(&c);
    open.owner = c.creator;
    open.payer = c.creator;
    assert_eq!(
        w.pay(&[c.creator], Instruction::OpenDeposit(open)),
        Ok(Outcome::DepositOpened)
    );
}

#[test]
fn open_rejected_without_creator_signature() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let open = Instruction::OpenDeposit(w.open_instruction(&c));
    assert_eq!(w.pay(&[c.owner], open), Err(Error::MissingCreatorSignature));
}

#[test]
fn open_rejected_without_owner_signature() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let mut open = w.open_instruction(&c);
    open.payer = c.creator;
    assert_eq!(
        w.pay(&[c.creator], Instruction::OpenDeposit(open)),
        Err(Error::MissingOwnerSignature)
    );
}

#[test]
fn open_rejected_without_payer_signature() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let mut open = w.open_instruction(&c);
    open.payer = key(0xEE, 1);
    w.ledger.airdrop(open.payer, LAMPORTS);
    assert_eq!(
        w.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open)),
        Err(Error::MissingPayerSignature)
    );
}

#[test]
fn open_rejected_for_unknown_mint() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let mut open = w.open_instruction(&c);
    open.mint = key(0xEE, 2);
    assert_eq!(
        w.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open)),
        Err(Error::MintNotFound)
    );
}

#[test]
fn open_rejected_for_wrapped_sol_unless_allowed() {
    for allowed in [false, true] {
        let mut w = World::new(Params {
            wrapped_sol_allowed: allowed,
            ..params()
        });
        assert!(w.ledger.create_mint(WRAPPED_SOL_MINT, TOKEN_PROGRAM));
        let c = w.customer(1, 0);
        let mut open = w.open_instruction(&c);
        open.mint = WRAPPED_SOL_MINT;
        let result = w.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open));
        if allowed {
            assert_eq!(result, Ok(Outcome::DepositOpened));
        } else {
            assert_eq!(result, Err(Error::MintNotAllowed));
        }
    }
}

#[test]
fn open_rejected_for_a_look_alike_token_program() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let mut open = w.open_instruction(&c);
    open.token_program = key(0xEE, 3);
    assert_eq!(
        w.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open)),
        Err(Error::TokenProgram)
    );
}

#[test]
fn open_with_the_newer_token_program_follows_the_parameter() {
    let newer_mint = key(0xB3, 0);
    for (setting, expected) in [
        (TokenPrograms::OriginalOnly, Err(Error::TokenProgram)),
        (TokenPrograms::OriginalAndNewer, Ok(Outcome::DepositOpened)),
    ] {
        let mut w = World::new(Params {
            token_programs: setting,
            ..params()
        });
        assert!(w.ledger.create_mint(newer_mint, NEWER_TOKEN_PROGRAM));
        let c = w.customer(1, 0);
        let mut open = w.open_instruction(&c);
        open.mint = newer_mint;
        open.token_program = NEWER_TOKEN_PROGRAM;
        assert_eq!(
            w.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open)),
            expected
        );
        // A mint of the original program is never accepted under the
        // newer program's name.
        let d = w.customer(2, 0);
        let mut open = w.open_instruction(&d);
        open.token_program = NEWER_TOKEN_PROGRAM;
        assert_eq!(
            w.pay(&[d.creator, d.owner], Instruction::OpenDeposit(open)),
            Err(Error::TokenProgram)
        );
    }
}

#[test]
fn open_rejected_at_wrong_addresses() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let other = w.customer(2, 0);
    let theirs = w.open_instruction(&other);
    let good = w.open_instruction(&c);

    let mut open = good;
    open.deposit = theirs.deposit;
    assert_eq!(
        w.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open)),
        Err(Error::DepositAddress)
    );
    let mut open = good;
    open.fund = theirs.fund;
    assert_eq!(
        w.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open)),
        Err(Error::FundAddress)
    );
    let mut open = good;
    open.escrow = good.fund;
    assert_eq!(
        w.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open)),
        Err(Error::EscrowAddress)
    );
}

#[test]
fn open_rejected_when_the_deposit_exists() {
    let mut w = World::new(params());
    let c = w.opened(1, 10, 10, 0);
    assert_eq!(w.open(&c), Err(Error::DepositExists));
    assert_eq!(w.fund_of(&c), 10);
}

#[test]
fn open_rejected_when_the_payer_cannot_cover_the_storage_deposit() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let mut open = w.open_instruction(&c);
    open.payer = key(0xEE, 4);
    assert_eq!(
        w.pay(
            &[c.creator, c.owner, open.payer],
            Instruction::OpenDeposit(open)
        ),
        Err(Error::InsufficientLamports)
    );
}

#[test]
fn funding_accepted_from_anyone_by_ordinary_transfer() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (100, 50));
    // A stranger can add to someone else's deposit.
    let stranger = w.customer(2, 30);
    let deposit = w.deposit(&c);
    assert_eq!(
        w.transfer(stranger.owner, stranger.wallet, deposit.fund, 20),
        Ok(())
    );
    assert_eq!(
        w.transfer(stranger.owner, stranger.wallet, deposit.escrow, 10),
        Ok(())
    );
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (120, 60));
}

#[test]
fn transfer_rejected_out_of_a_fund_or_escrow_whoever_signs() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    let deposit = w.deposit(&c);
    for from in [deposit.fund, deposit.escrow] {
        for signer in [c.owner, c.creator, deposit.address] {
            assert_eq!(
                w.transfer(signer, from, c.wallet, 1),
                Err(Error::ProgramControlledAccount)
            );
        }
    }
}

#[test]
fn transfer_rejected_cases() {
    let mut w = World::new(params());
    let c = w.opened(1, 0, 0, 10);
    let fund = w.deposit(&c).fund;
    let other_wallet = key(0xEE, 5);
    w.wallet(other_wallet, c.owner, OTHER_MINT, 10);
    assert_eq!(
        w.transfer(c.creator, c.wallet, fund, 1),
        Err(Error::MissingTokenOwnerSignature)
    );
    assert_eq!(
        w.transfer(c.owner, other_wallet, fund, 1),
        Err(Error::TokenMintMismatch)
    );
    assert_eq!(
        w.transfer(c.owner, c.wallet, fund, 11),
        Err(Error::InsufficientTokens)
    );
    assert_eq!(
        w.transfer(c.owner, c.wallet, key(0xEE, 6), 1),
        Err(Error::TokenAccountNotFound)
    );
    assert_eq!(
        w.transfer(c.owner, key(0xEE, 6), fund, 1),
        Err(Error::TokenAccountNotFound)
    );
}

// -------------------------------------------------------------------
// Withdrawal.
// -------------------------------------------------------------------

#[test]
fn request_accepted_with_named_amounts() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    w.advance(7);
    assert_eq!(
        w.request(&c, c.owner, SOME),
        Ok(Outcome::WithdrawalRequested { unlock_slot: 107 })
    );
    let pending = w.deposit(&c).pending.unwrap();
    assert_eq!(
        (pending.request, pending.requested_slot, pending.unlock_slot),
        (SOME, 7, 107)
    );
    // A request moves nothing.
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (100, 50));
}

#[test]
fn request_accepted_for_everything_where_that_is_the_rule() {
    let mut w = World::new(Params {
        withdrawal_amounts: WithdrawalAmounts::Everything,
        ..params()
    });
    let c = w.opened(1, 100, 50, 0);
    assert_eq!(
        w.request(&c, c.owner, WithdrawalRequest::Everything),
        Ok(Outcome::WithdrawalRequested { unlock_slot: 100 })
    );
}

#[test]
fn request_rejected_in_the_wrong_form() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    assert_eq!(
        w.request(&c, c.owner, WithdrawalRequest::Everything),
        Err(Error::WithdrawalForm)
    );
    let mut w = World::new(Params {
        withdrawal_amounts: WithdrawalAmounts::Everything,
        ..params()
    });
    let c = w.opened(1, 100, 50, 0);
    assert_eq!(w.request(&c, c.owner, SOME), Err(Error::WithdrawalForm));
}

#[test]
fn request_rejected_for_nothing() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    let nothing = WithdrawalRequest::Named { fund: 0, escrow: 0 };
    assert_eq!(
        w.request(&c, c.owner, nothing),
        Err(Error::NothingRequested)
    );
}

#[test]
fn request_rejected_without_the_owner_key() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    assert_eq!(
        w.request(&c, c.creator, SOME),
        Err(Error::MissingOwnerSignature)
    );
    assert_eq!(w.deposit(&c).pending, None);
}

#[test]
fn request_rejected_for_a_missing_or_misplaced_deposit() {
    let mut w = World::new(params());
    let c = w.customer(1, 0);
    let other = w.opened(2, 10, 10, 0);
    let address = deposit_address(w.ledger.program_id(), &c.creator);
    let mut request = RequestWithdrawal {
        creator: c.creator,
        deposit: address,
        request: SOME,
    };
    assert_eq!(
        w.pay(&[c.owner], Instruction::RequestWithdrawal(request)),
        Err(Error::DepositNotFound)
    );
    // The owner of one deposit names its own record under another's
    // creator key.
    request.creator = other.creator;
    assert_eq!(
        w.pay(&[c.owner], Instruction::RequestWithdrawal(request)),
        Err(Error::DepositAddress)
    );
}

#[test]
fn second_request_rejected_where_it_is_refused() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    w.request(&c, c.owner, SOME).unwrap();
    w.advance(50);
    let more = WithdrawalRequest::Named {
        fund: 100,
        escrow: 50,
    };
    assert_eq!(w.request(&c, c.owner, more), Err(Error::WithdrawalPending));
    assert_eq!(w.deposit(&c).pending.unwrap().unlock_slot, 100);
}

#[test]
fn second_request_accepted_where_it_replaces_and_the_delay_restarts() {
    let mut w = World::new(Params {
        second_request: SecondRequest::ReplacesAndRestarts,
        ..params()
    });
    let c = w.opened(1, 100, 50, 0);
    w.request(&c, c.owner, SOME).unwrap();
    w.advance(50);
    let more = WithdrawalRequest::Named {
        fund: 100,
        escrow: 50,
    };
    assert_eq!(
        w.request(&c, c.owner, more),
        Ok(Outcome::WithdrawalRequested { unlock_slot: 150 })
    );
    assert_eq!(w.deposit(&c).pending.unwrap().request, more);
}

#[test]
fn request_with_claims_outstanding_follows_the_parameter() {
    for (refused, expected) in [
        (false, Ok(Outcome::WithdrawalRequested { unlock_slot: 100 })),
        (true, Err(Error::ClaimsOutstanding)),
    ] {
        let mut w = World::new(Params {
            request_refused_with_claims: refused,
            ..params()
        });
        let (c, _, _) = w.slashed();
        assert_eq!(w.request(&c, c.owner, SOME), expected);
    }
}

#[test]
fn request_rejected_when_the_unlock_slot_would_overflow() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    w.advance(u64::MAX - 99);
    assert_eq!(w.request(&c, c.owner, SOME), Err(Error::SlotOverflow));
    // One slot earlier it fits exactly. This is a fresh ledger because
    // slots do not run backward.
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    w.advance(u64::MAX - 100);
    assert_eq!(
        w.request(&c, c.owner, SOME),
        Ok(Outcome::WithdrawalRequested {
            unlock_slot: u64::MAX
        })
    );
}

#[test]
fn cancel_accepted() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    w.request(&c, c.owner, SOME).unwrap();
    assert_eq!(w.cancel(&c, c.owner), Ok(Outcome::WithdrawalCanceled));
    assert_eq!(w.deposit(&c).pending, None);
    w.advance(200);
    assert_eq!(w.complete(&c, c.owner), Err(Error::NoWithdrawalPending));
}

#[test]
fn cancel_rejected_cases() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    assert_eq!(w.cancel(&c, c.owner), Err(Error::NoWithdrawalPending));
    w.request(&c, c.owner, SOME).unwrap();
    assert_eq!(w.cancel(&c, c.creator), Err(Error::MissingOwnerSignature));
    assert!(w.deposit(&c).pending.is_some());

    let mut w = World::new(Params {
        withdrawal_cancel: false,
        ..params()
    });
    let c = w.opened(1, 100, 50, 0);
    w.request(&c, c.owner, SOME).unwrap();
    assert_eq!(w.cancel(&c, c.owner), Err(Error::InstructionNotAdopted));
}

#[test]
fn complete_accepted_at_the_unlock_slot_and_not_one_slot_before() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    w.request(&c, c.owner, SOME).unwrap();
    w.advance(99);
    assert_eq!(w.complete(&c, c.owner), Err(Error::WithdrawalLocked));
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (100, 50));
    w.advance(1);
    assert_eq!(
        w.complete(&c, c.owner),
        Ok(Outcome::WithdrawalCompleted {
            fund_amount: 40,
            escrow_amount: 10
        })
    );
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (60, 40));
    assert_eq!(w.ledger.balance(&c.wallet), 50);
    assert_eq!(w.deposit(&c).pending, None);
    // The request is spent. A second completion needs a second request.
    assert_eq!(w.complete(&c, c.owner), Err(Error::NoWithdrawalPending));
}

#[test]
fn complete_accepted_for_less_when_the_accounts_hold_less() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    let s = w.seller(1);
    let all = WithdrawalRequest::Named {
        fund: 100,
        escrow: 50,
    };
    w.request(&c, c.owner, all).unwrap();
    let (ticket, rand) = w.winner(&c, s.key, 70);
    w.redeem(&ticket, rand, s.wallet).unwrap();
    w.advance(100);
    assert_eq!(
        w.complete(&c, c.owner),
        Ok(Outcome::WithdrawalCompleted {
            fund_amount: 30,
            escrow_amount: 50
        })
    );
}

#[test]
fn complete_accepted_for_everything_held_at_completion() {
    let mut w = World::new(Params {
        withdrawal_amounts: WithdrawalAmounts::Everything,
        ..params()
    });
    let c = w.opened(1, 100, 50, 25);
    w.request(&c, c.owner, WithdrawalRequest::Everything)
        .unwrap();
    // Tokens added after the request leave with it.
    w.fund(&c, 25, 0);
    w.advance(100);
    assert_eq!(
        w.complete(&c, c.owner),
        Ok(Outcome::WithdrawalCompleted {
            fund_amount: 125,
            escrow_amount: 50
        })
    );
    assert_eq!(w.ledger.balance(&c.wallet), 175);
}

#[test]
fn complete_rejected_without_the_owner_key() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    w.request(&c, c.owner, SOME).unwrap();
    w.advance(100);
    assert_eq!(w.complete(&c, c.creator), Err(Error::MissingOwnerSignature));
}

#[test]
fn complete_rejected_with_substituted_accounts() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    let rich = w.opened(2, 1_000, 500, 0);
    w.request(&c, c.owner, SOME).unwrap();
    w.advance(100);
    let good = w.complete_instruction(&c, c.wallet);
    let theirs = w.deposit(&rich);

    let mut a = good;
    a.fund = theirs.fund;
    assert_eq!(
        w.pay(&[c.owner], Instruction::CompleteWithdrawal(a)),
        Err(Error::FundAddress)
    );
    let mut a = good;
    a.escrow = theirs.escrow;
    assert_eq!(
        w.pay(&[c.owner], Instruction::CompleteWithdrawal(a)),
        Err(Error::EscrowAddress)
    );
    let mut a = good;
    a.deposit = theirs.address;
    assert_eq!(
        w.pay(&[c.owner], Instruction::CompleteWithdrawal(a)),
        Err(Error::DepositAddress)
    );
    let mut a = good;
    a.token_program = key(0xEE, 1);
    assert_eq!(
        w.pay(&[c.owner], Instruction::CompleteWithdrawal(a)),
        Err(Error::TokenProgram)
    );
    assert_eq!((w.fund_of(&rich), w.escrow_of(&rich)), (1_000, 500));
}

#[test]
fn complete_rejected_for_a_bad_destination() {
    let mut w = World::new(params());
    let c = w.opened(1, 100, 50, 0);
    w.request(&c, c.owner, SOME).unwrap();
    w.advance(100);
    let deposit = w.deposit(&c);
    let wrong_mint = key(0xEE, 2);
    w.wallet(wrong_mint, c.owner, OTHER_MINT, 0);
    for (destination, error) in [
        (deposit.fund, Error::DestinationIsDepositAccount),
        (deposit.escrow, Error::DestinationIsDepositAccount),
        (key(0xEE, 3), Error::DestinationNotFound),
        (wrong_mint, Error::DestinationMint),
    ] {
        let a = w.complete_instruction(&c, destination);
        assert_eq!(
            w.pay(&[c.owner], Instruction::CompleteWithdrawal(a)),
            Err(error)
        );
    }
}

#[test]
fn complete_rejected_while_a_claim_is_outstanding_and_accepted_once_it_is_paid() {
    let mut w = World::new(params());
    let (c, s, hash) = w.slashed();
    w.fund(&c, 0, 30);
    let escrow_only = WithdrawalRequest::Named {
        fund: 0,
        escrow: 30,
    };
    w.request(&c, c.owner, escrow_only).unwrap();
    w.advance(100);
    assert_eq!(w.complete(&c, c.owner), Err(Error::ClaimsOutstanding));
    w.fund(&c, 50, 0);
    assert_eq!(
        w.settle(&hash),
        Ok(Outcome::ClaimSettled {
            paid: 50,
            still_owed: 0
        })
    );
    assert_eq!(
        w.complete(&c, c.owner),
        Ok(Outcome::WithdrawalCompleted {
            fund_amount: 0,
            escrow_amount: 30
        })
    );
    assert_eq!(w.ledger.balance(&s.wallet), 150);
}

// -------------------------------------------------------------------
// Closing a deposit.
// -------------------------------------------------------------------

fn closing() -> Params {
    Params {
        deposit_close: true,
        ..params()
    }
}

#[test]
fn close_deposit_accepted_when_empty_and_it_can_be_opened_again() {
    let mut w = World::new(closing());
    let c = w.opened(1, 0, 0, 0);
    let rent = w.ledger.params().deposit_rent;
    assert_eq!(
        w.close_deposit(&c, c.owner),
        Ok(Outcome::DepositClosed { rent })
    );
    assert!(w.ledger.deposit(&c.creator).is_none());
    assert_eq!(w.ledger.lamports(&c.owner), LAMPORTS);
    assert_eq!(w.open(&c), Ok(Outcome::DepositOpened));
}

#[test]
fn close_deposit_rejected_where_it_is_not_adopted() {
    let mut w = World::new(params());
    let c = w.opened(1, 0, 0, 0);
    assert_eq!(
        w.close_deposit(&c, c.owner),
        Err(Error::InstructionNotAdopted)
    );
}

#[test]
fn close_deposit_rejected_without_the_owner_key() {
    let mut w = World::new(closing());
    let c = w.opened(1, 0, 0, 0);
    assert_eq!(
        w.close_deposit(&c, c.creator),
        Err(Error::MissingOwnerSignature)
    );
}

#[test]
fn close_deposit_rejected_when_the_storage_deposit_goes_elsewhere() {
    let mut w = World::new(closing());
    let c = w.opened(1, 0, 0, 0);
    let close = CloseDeposit {
        creator: c.creator,
        deposit: w.deposit(&c).address,
        rent_to: c.creator,
    };
    assert_eq!(
        w.pay(&[c.owner], Instruction::CloseDeposit(close)),
        Err(Error::RentDestination)
    );
}

#[test]
fn close_deposit_rejected_while_it_holds_anything() {
    let mut w = World::new(closing());
    let c = w.opened(1, 1, 0, 0);
    assert_eq!(w.close_deposit(&c, c.owner), Err(Error::DepositNotEmpty));
    let c = w.opened(2, 0, 1, 0);
    assert_eq!(w.close_deposit(&c, c.owner), Err(Error::DepositNotEmpty));
    // Empty, but with a withdrawal pending.
    let c = w.opened(3, 5, 0, 0);
    let all = WithdrawalRequest::Named { fund: 5, escrow: 0 };
    w.request(&c, c.owner, all).unwrap();
    let s = w.seller(1);
    let (ticket, rand) = w.winner(&c, s.key, 5);
    w.redeem(&ticket, rand, s.wallet).unwrap();
    assert_eq!(w.close_deposit(&c, c.owner), Err(Error::DepositNotEmpty));
}

#[test]
fn close_deposit_rejected_with_claims_outstanding() {
    let mut w = World::new(closing());
    let (c, _, _) = w.slashed();
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (0, 0));
    assert_eq!(w.close_deposit(&c, c.owner), Err(Error::ClaimsOutstanding));
}

#[test]
fn close_deposit_rejected_when_there_is_none() {
    let mut w = World::new(closing());
    let c = w.customer(1, 0);
    let close = CloseDeposit {
        creator: c.creator,
        deposit: deposit_address(w.ledger.program_id(), &c.creator),
        rent_to: c.owner,
    };
    assert_eq!(
        w.pay(&[c.owner], Instruction::CloseDeposit(close)),
        Err(Error::DepositNotFound)
    );
}

// -------------------------------------------------------------------
// Redemption.
// -------------------------------------------------------------------

/// A customer with a fund of 1,000 and an escrow of 500, and a seller.
fn pair(w: &mut World) -> (Customer, super::support::Seller) {
    (w.opened(1, 1_000, 500, 0), w.seller(1))
}

#[test]
fn redeem_accepted_and_paid_in_full() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    let r = w.redeem(&ticket, rand, s.wallet).unwrap();
    assert_eq!(r.ticket_hash, ticket.hash::<Sha2>());
    assert_eq!((r.payout, r.paid, r.owed), (300, 300, 0));
    assert_eq!((r.slashed, r.burned), (false, 0));
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (700, 500));
    assert_eq!(w.ledger.balance(&s.wallet), 300);
    let receipt = *w.ledger.receipt(&r.ticket_hash).unwrap();
    assert_eq!(
        (receipt.owed, receipt.expiry, receipt.payout_account),
        (0, ticket.expiry, s.wallet)
    );
    assert_eq!(receipt.payer, s.key);
    assert_eq!(
        w.ledger.lamports(&s.key),
        LAMPORTS - w.ledger.params().receipt_rent
    );
}

#[test]
fn redeem_accepted_for_the_whole_fund_without_a_slash() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 1_000);
    let r = w.redeem(&ticket, rand, s.wallet).unwrap();
    assert_eq!((r.paid, r.owed, r.slashed), (1_000, 0, false));
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (0, 500));
    assert_eq!(w.deposit(&c).claims, 0);
}

#[test]
fn redeem_accepted_in_part_with_the_escrow_burned_and_a_claim_recorded() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 1_001);
    let r = w.redeem(&ticket, rand, s.wallet).unwrap();
    assert_eq!((r.payout, r.paid, r.owed), (1_001, 1_000, 1));
    assert_eq!((r.slashed, r.burned), (true, 500));
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (0, 0));
    assert_eq!(w.ledger.burned(&MINT), 500);
    assert_eq!(w.ledger.balance(&s.wallet), 1_000);
    assert_eq!(w.deposit(&c).claims, 1);
    assert_eq!(w.ledger.receipt(&r.ticket_hash).unwrap().owed, 1);
}

#[test]
fn redeem_accepted_after_a_slash_with_the_escrow_already_empty() {
    let mut w = World::new(params());
    let (c, s, _) = w.slashed();
    w.fund(&c, 20, 0);
    let (ticket, rand) = w.winner(&c, s.key, 70);
    let r = w.redeem(&ticket, rand, s.wallet).unwrap();
    assert_eq!((r.paid, r.owed), (20, 50));
    assert_eq!((r.slashed, r.burned), (true, 0));
    assert_eq!(w.deposit(&c).claims, 100);
    assert_eq!(w.ledger.burned(&MINT), 50);
}

#[test]
fn redeem_accepted_with_the_payout_decayed() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    // Decay starts at slot 20 and the interval is 10 slots.
    let cases = [(20, 800), (29, 800), (30, 400), (49, 200), (50, 100)];
    let mut slot = 0;
    for (at, payout) in cases {
        let (ticket, rand) = w.ticket(&c, s.key, 800, u64::MAX, 20, 1_000);
        w.advance(at - slot);
        slot = at;
        let r = w.redeem(&ticket, rand, s.wallet).unwrap();
        assert_eq!((r.payout, r.paid), (payout, payout), "at slot {at}");
        w.fund_from_nowhere(&c, payout);
    }
}

#[test]
fn redeem_accepted_past_the_last_halving_for_zero_or_for_the_floor() {
    for (floor, payout) in [
        (DecayFloor::Zero, 0),
        (DecayFloor::AfterHalvings(3), 100),
        (DecayFloor::AfterHalvings(0), 800),
    ] {
        let mut w = World::new(Params {
            decay_floor: floor,
            ..params()
        });
        let (c, s) = pair(&mut w);
        let (ticket, rand) = w.ticket(&c, s.key, 800, u64::MAX, 20, 5_000);
        // 100 intervals past the decay start.
        w.advance(1_020);
        let r = w.redeem(&ticket, rand, s.wallet).unwrap();
        assert_eq!((r.payout, r.paid, r.slashed), (payout, payout, false));
        assert!(w.ledger.receipt(&r.ticket_hash).is_some());
    }
}

#[test]
fn redeem_accepted_at_the_expiry_slot_and_rejected_one_slot_later() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (first, rand1) = w.ticket(&c, s.key, 10, u64::MAX, 50, 50);
    let (second, rand2) = w.ticket(&c, s.key, 10, u64::MAX, 50, 50);
    w.advance(50);
    assert!(w.redeem(&first, rand1, s.wallet).is_ok());
    w.advance(1);
    assert_eq!(w.redeem(&second, rand2, s.wallet), Err(Error::Expired));
}

#[test]
fn redeem_decides_winners_by_the_real_win_test() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (mut won, mut lost) = (0, 0);
    // A threshold of one half. Each ticket is redeemed whether or not the
    // seller would bother, and the program must agree with `fsp-wire`.
    while won < 5 || lost < 5 {
        let (ticket, rand) = w.ticket(&c, s.key, 1, u64::MAX / 2, 1_000, 2_000);
        let result = w.redeem(&ticket, rand, s.wallet);
        if ticket.wins::<Sha2>(&rand) {
            assert!(result.is_ok());
            won += 1;
        } else {
            assert_eq!(result, Err(Error::NotAWinner));
            lost += 1;
        }
    }
    assert_eq!(w.ledger.balance(&s.wallet), won);
}

#[test]
fn redeem_rejected_without_the_recipient_signature() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    let mut tx = w.redeem_tx(&ticket, rand, s.wallet);
    tx.signers = [c.creator, c.owner].into();
    assert_eq!(w.redeem_with(&tx), Err(Error::MissingRecipientSignature));
}

#[test]
fn redeem_rejected_for_a_missing_or_misplaced_deposit() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let unopened = w.customer(2, 0);
    let (ticket, rand) = w.winner(&unopened, s.key, 300);
    assert_eq!(
        w.redeem(&ticket, rand, s.wallet),
        Err(Error::DepositNotFound)
    );
    let mut redeem = w.redeem_instruction(&ticket, rand, s.wallet);
    redeem.deposit = w.deposit(&c).address;
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::DepositAddress)
    );
}

#[test]
fn redeem_rejected_with_another_deposits_fund_or_escrow() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let rich = w.opened(2, 9_000, 9_000, 0);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    let good = w.redeem_instruction(&ticket, rand, s.wallet);
    let mut redeem = good;
    redeem.fund = w.deposit(&rich).fund;
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::FundAddress)
    );
    let mut redeem = good;
    redeem.escrow = w.deposit(&rich).escrow;
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::EscrowAddress)
    );
}

#[test]
fn redeem_rejected_for_a_look_alike_token_program() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    let mut redeem = w.redeem_instruction(&ticket, rand, s.wallet);
    redeem.token_program = key(0xEE, 1);
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::TokenProgram)
    );
}

#[test]
fn redeem_rejected_for_a_bad_payout_account() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let deposit = w.deposit(&c);
    let wrong_mint = key(0xEE, 2);
    w.wallet(wrong_mint, s.key, OTHER_MINT, 0);
    let someone_elses = key(0xEE, 3);
    w.wallet(someone_elses, key(0xEE, 4), MINT, 0);
    for (account, error) in [
        (deposit.fund, Error::PayoutAccountIsDepositAccount),
        (deposit.escrow, Error::PayoutAccountIsDepositAccount),
        (key(0xEE, 5), Error::PayoutAccountNotFound),
        (wrong_mint, Error::PayoutAccountMint),
        (someone_elses, Error::PayoutAccountOwner),
    ] {
        let (ticket, rand) = w.winner(&c, s.key, 300);
        assert_eq!(w.redeem(&ticket, rand, account), Err(error));
    }
}

#[test]
fn redeem_accepted_to_any_account_of_the_mint_where_that_is_the_rule() {
    let mut w = World::new(Params {
        payout_destination: PayoutDestination::AnyOfMint,
        ..params()
    });
    let (c, s) = pair(&mut w);
    let cold_storage = key(0xEE, 3);
    w.wallet(cold_storage, key(0xEE, 4), MINT, 0);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    let r = w.redeem(&ticket, rand, cold_storage).unwrap();
    assert_eq!(w.ledger.balance(&cold_storage), 300);
    assert_eq!(
        w.ledger.receipt(&r.ticket_hash).unwrap().payout_account,
        cold_storage
    );
    // The deposit's own accounts are still refused.
    let deposit = w.deposit(&c);
    for account in [deposit.fund, deposit.escrow] {
        let (ticket, rand) = w.winner(&c, s.key, 300);
        assert_eq!(
            w.redeem(&ticket, rand, account),
            Err(Error::PayoutAccountIsDepositAccount)
        );
    }
}

#[test]
fn redeem_rejected_with_the_receipt_at_the_wrong_address() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    let (other, _) = w.winner(&c, s.key, 300);
    let mut redeem = w.redeem_instruction(&ticket, rand, s.wallet);
    redeem.receipt = receipt_address(w.ledger.program_id(), &other.hash::<Sha2>());
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::ReceiptAddress)
    );
}

/// The redeem instruction for a ticket with one field changed after
/// signing, and its receipt address recomputed to match, as a redeemer
/// trying its luck would send it.
fn altered(
    w: &World,
    ticket: &fsp_wire::ticket::Ticket,
    rand: [u8; 32],
    payout: Key,
    change: impl FnOnce(&mut crate::instruction::Redeem),
) -> Transaction {
    let mut redeem = w.redeem_instruction(ticket, rand, payout);
    change(&mut redeem);
    let hash = redeem.ticket_hash(w.ledger.program_id());
    redeem.receipt = receipt_address(w.ledger.program_id(), &hash);
    redeem_tx_with(ticket, redeem)
}

#[test]
fn redeem_rejected_when_any_signed_field_is_altered() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.ticket(&c, s.key, 300, u64::MAX - 1, 20, 40);
    let changes: [fn(&mut crate::instruction::Redeem); 6] = [
        |r| r.face_value = 1_000,
        |r| r.win_prob = u64::MAX,
        |r| r.decay_start = 40,
        |r| r.expiry = 4_000,
        |r| r.nonce[0] ^= 1,
        |r| r.rand[0] ^= 1,
    ];
    for change in changes {
        let tx = altered(&w, &ticket, rand, s.wallet, change);
        assert_eq!(w.redeem_with(&tx), Err(Error::SignatureCheckMessage));
    }
    assert_eq!(w.fund_of(&c), 1_000);
}

#[test]
fn redeem_rejected_when_the_signature_itself_is_invalid() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (mut ticket, rand) = w.winner(&c, s.key, 300);
    ticket.creator_sig[5] ^= 1;
    // The built-in program fails the transaction before the payment
    // program runs.
    let tx = w.redeem_tx(&ticket, rand, s.wallet);
    let failed = w.run(&tx).unwrap_err();
    assert_eq!((failed.index, failed.error), (0, Error::Ed25519Rejected));
}

#[test]
fn redeem_rejected_when_the_signature_check_reference_is_in_the_wrong_form() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    let mut redeem = w.redeem_instruction(&ticket, rand, s.wallet);
    redeem.signature_check_index = Some(0);
    assert_eq!(
        w.redeem_with(&redeem_tx_with(&ticket, redeem)),
        Err(Error::SignatureCheckIndex)
    );

    let mut w = World::new(Params {
        signature_check_location: SignatureCheckLocation::NamedIndex,
        ..params()
    });
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    assert_eq!(
        w.redeem(&ticket, rand, s.wallet),
        Err(Error::SignatureCheckIndex)
    );
}

#[test]
fn redeem_accepted_with_a_named_signature_check_where_that_is_the_rule() {
    let mut w = World::new(Params {
        signature_check_location: SignatureCheckLocation::NamedIndex,
        ..params()
    });
    let (c, s) = pair(&mut w);
    let (first, rand1) = w.winner(&c, s.key, 300);
    let (second, rand2) = w.winner(&c, s.key, 200);
    let mut redeem1 = w.redeem_instruction(&first, rand1, s.wallet);
    let mut redeem2 = w.redeem_instruction(&second, rand2, s.wallet);
    // Both checks first, then both payments, each naming its own.
    redeem1.signature_check_index = Some(0);
    redeem2.signature_check_index = Some(1);
    let tx = Transaction::new(
        &[s.key],
        vec![
            TxInstruction::SignatureCheck(check_for(&first)),
            TxInstruction::SignatureCheck(check_for(&second)),
            TxInstruction::Payment(Instruction::Redeem(redeem1)),
            TxInstruction::Payment(Instruction::Redeem(redeem2)),
        ],
    );
    assert!(w.run(&tx).is_ok());
    assert_eq!(w.ledger.balance(&s.wallet), 500);

    // Naming the other ticket's check is refused.
    let (third, rand3) = w.winner(&c, s.key, 100);
    let (fourth, _) = w.winner(&c, s.key, 100);
    let mut redeem3 = w.redeem_instruction(&third, rand3, s.wallet);
    redeem3.signature_check_index = Some(1);
    let tx = Transaction::new(
        &[s.key],
        vec![
            TxInstruction::SignatureCheck(check_for(&third)),
            TxInstruction::SignatureCheck(check_for(&fourth)),
            TxInstruction::Payment(Instruction::Redeem(redeem3)),
        ],
    );
    assert_eq!(w.redeem_with(&tx), Err(Error::SignatureCheckMessage));
}

#[test]
fn signature_check_inspection_accepts_one_form_only() {
    let creator = [7u8; 32];
    let hash = [9u8; 32];
    let good = crate::instruction::SignatureCheck::canonical(creator, &hash, [1; 64]);
    let inspect = |check: crate::instruction::SignatureCheck| {
        inspect_signature_check(Some(&TxInstruction::SignatureCheck(check)), &creator, &hash)
    };
    assert_eq!(inspect(good.clone()), Ok(()));

    assert_eq!(
        inspect_signature_check(None, &creator, &hash),
        Err(Error::SignatureCheckMissing)
    );
    let other = TxInstruction::Other {
        program_id: ED25519_PROGRAM,
    };
    assert_eq!(
        inspect_signature_check(Some(&other), &creator, &hash),
        Err(Error::SignatureCheckMissing)
    );

    let mut check = good.clone();
    check.program_id = key(0xEE, 1);
    assert_eq!(inspect(check), Err(Error::SignatureCheckProgram));
    for count in [0, 2, 255] {
        let mut check = good.clone();
        check.signature_count = count;
        assert_eq!(inspect(check), Err(Error::SignatureCheckCount));
    }
    for source in [DataSource::Instruction(0), DataSource::Instruction(1)] {
        let mut check = good.clone();
        check.signature_source = source;
        assert_eq!(inspect(check), Err(Error::SignatureCheckIndirect));
        let mut check = good.clone();
        check.public_key_source = source;
        assert_eq!(inspect(check), Err(Error::SignatureCheckIndirect));
        let mut check = good.clone();
        check.message_source = source;
        assert_eq!(inspect(check), Err(Error::SignatureCheckIndirect));
    }
    let mut check = good.clone();
    check.public_key[31] ^= 1;
    assert_eq!(inspect(check), Err(Error::SignatureCheckKey));
    let mut check = good.clone();
    check.message[0] ^= 1;
    assert_eq!(inspect(check), Err(Error::SignatureCheckMessage));
    // The right hash with something after it, and a prefix of it.
    let mut check = good.clone();
    check.message.push(0);
    assert_eq!(inspect(check), Err(Error::SignatureCheckMessage));
    let mut check = good;
    check.message.truncate(31);
    assert_eq!(inspect(check), Err(Error::SignatureCheckMessage));
}

#[test]
fn redeem_rejected_a_second_time() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.winner(&c, s.key, 300);
    assert!(w.redeem(&ticket, rand, s.wallet).is_ok());
    assert_eq!(
        w.redeem(&ticket, rand, s.wallet),
        Err(Error::AlreadyRedeemed)
    );
    assert_eq!(w.fund_of(&c), 700);
}

#[test]
fn redeem_rejected_when_the_redeemer_cannot_pay_for_the_receipt() {
    let mut w = World::new(params());
    let c = w.opened(1, 1_000, 500, 0);
    let poor = key(0xEE, 1);
    let wallet = key(0xEE, 2);
    w.wallet(wallet, poor, MINT, 0);
    let (ticket, rand) = w.winner(&c, poor, 300);
    assert_eq!(
        w.redeem(&ticket, rand, wallet),
        Err(Error::InsufficientLamports)
    );
}

#[test]
fn redeem_rejected_when_the_total_of_claims_would_overflow() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (first, rand1) = w.winner(&c, s.key, u64::MAX);
    let (second, rand2) = w.winner(&c, s.key, u64::MAX);
    let r = w.redeem(&first, rand1, s.wallet).unwrap();
    assert_eq!(r.owed, u64::MAX - 1_000);
    assert_eq!(
        w.redeem(&second, rand2, s.wallet),
        Err(Error::ClaimsOverflow)
    );
    assert_eq!(w.deposit(&c).claims, u64::MAX - 1_000);
}

#[test]
fn the_model_takes_the_signature_check_as_given_when_told_to() {
    // With `AssumeValid`, a well-formed check passes whatever its
    // signature bytes, which is the model's "the check passed" input.
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (mut ticket, rand) = w.winner(&c, s.key, 300);
    ticket.creator_sig = [0; 64];
    let tx = w.redeem_tx(&ticket, rand, s.wallet);
    let mut ledger = w.ledger.clone();
    assert!(ledger.execute(&tx, &AssumeValid).is_ok());
    assert_eq!(ledger.balance(&s.wallet), 300);
}

// -------------------------------------------------------------------
// Settling claims.
// -------------------------------------------------------------------

#[test]
fn settle_accepted_in_full_by_anyone() {
    let mut w = World::new(params());
    let (c, s, hash) = w.slashed();
    w.fund(&c, 80, 0);
    assert_eq!(
        w.settle(&hash),
        Ok(Outcome::ClaimSettled {
            paid: 50,
            still_owed: 0
        })
    );
    assert_eq!(w.ledger.balance(&s.wallet), 150);
    assert_eq!((w.fund_of(&c), w.deposit(&c).claims), (30, 0));
    assert_eq!(w.ledger.receipt(&hash).unwrap().owed, 0);
}

#[test]
fn settle_accepted_in_part_when_the_fund_holds_less() {
    let mut w = World::new(params());
    let (c, s, hash) = w.slashed();
    w.fund(&c, 20, 0);
    assert_eq!(
        w.settle(&hash),
        Ok(Outcome::ClaimSettled {
            paid: 20,
            still_owed: 30
        })
    );
    assert_eq!(w.ledger.balance(&s.wallet), 120);
    assert_eq!((w.fund_of(&c), w.deposit(&c).claims), (0, 30));
}

#[test]
fn settle_does_not_touch_a_refilled_escrow() {
    let mut w = World::new(params());
    let (c, _, hash) = w.slashed();
    w.fund(&c, 0, 500);
    assert_eq!(w.settle(&hash), Err(Error::FundEmpty));
    assert_eq!(w.escrow_of(&c), 500);
}

#[test]
fn settle_rejected_cases() {
    let mut w = World::new(params());
    let (c, s, hash) = w.slashed();
    let other = w.opened(2, 500, 500, 0);
    let good = w.settle_instruction(&hash);
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(good)),
        Err(Error::FundEmpty)
    );
    w.fund(&c, 80, 0);

    let mut a = good;
    a.ticket_hash[0] ^= 1;
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(a)),
        Err(Error::ReceiptNotFound)
    );
    let mut a = good;
    a.receipt[0] ^= 1;
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(a)),
        Err(Error::ReceiptAddress)
    );
    // Drawing on another customer's deposit to pay this one's debt.
    let mut a = good;
    a.creator = other.creator;
    a.deposit = w.deposit(&other).address;
    a.fund = w.deposit(&other).fund;
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(a)),
        Err(Error::ReceiptDeposit)
    );
    let mut a = good;
    a.deposit = w.deposit(&other).address;
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(a)),
        Err(Error::DepositAddress)
    );
    let mut a = good;
    a.fund = w.deposit(&other).fund;
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(a)),
        Err(Error::FundAddress)
    );
    let mut a = good;
    a.token_program = key(0xEE, 1);
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(a)),
        Err(Error::TokenProgram)
    );
    let mut a = good;
    a.payout_account = c.wallet;
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(a)),
        Err(Error::PayoutAccountMismatch)
    );
    assert_eq!((w.fund_of(&c), w.fund_of(&other)), (80, 500));

    assert!(w.pay(&[], Instruction::SettleClaim(good)).is_ok());
    assert_eq!(
        w.pay(&[], Instruction::SettleClaim(good)),
        Err(Error::NothingOwed)
    );
    assert_eq!(w.ledger.balance(&s.wallet), 150);
}

// -------------------------------------------------------------------
// Closing receipts.
// -------------------------------------------------------------------

#[test]
fn close_receipt_accepted_after_expiry_and_not_at_it() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.ticket(&c, s.key, 300, u64::MAX, 50, 60);
    let hash = w.redeem(&ticket, rand, s.wallet).unwrap().ticket_hash;
    let rent = w.ledger.params().receipt_rent;
    w.advance(60);
    assert_eq!(w.close_receipt(&hash, s.key), Err(Error::ReceiptNotExpired));
    w.advance(1);
    assert_eq!(
        w.close_receipt(&hash, s.key),
        Ok(Outcome::ReceiptClosed { rent })
    );
    assert!(w.ledger.receipt(&hash).is_none());
    assert_eq!(w.ledger.lamports(&s.key), LAMPORTS);
}

#[test]
fn close_receipt_by_a_stranger_follows_the_parameter() {
    for (closer, accepted) in [
        (ReceiptCloser::PayerOnly, false),
        (ReceiptCloser::Anyone, true),
    ] {
        let mut w = World::new(Params {
            receipt_closer: closer,
            ..params()
        });
        let (c, s) = pair(&mut w);
        let (ticket, rand) = w.ticket(&c, s.key, 300, u64::MAX, 50, 60);
        let hash = w.redeem(&ticket, rand, s.wallet).unwrap().ticket_hash;
        w.advance(61);
        let stranger = key(0xEE, 1);
        let result = w.close_receipt(&hash, stranger);
        if accepted {
            assert!(result.is_ok());
            // The storage deposit still goes to the payer.
            assert_eq!(w.ledger.lamports(&s.key), LAMPORTS);
            assert_eq!(w.ledger.lamports(&stranger), 0);
        } else {
            assert_eq!(result, Err(Error::MissingPayerSignature));
        }
        // Whoever submits it, the deposit cannot be sent elsewhere.
        let (ticket, rand) = w.ticket(&c, s.key, 300, u64::MAX, 70, 70);
        let hash = w.redeem(&ticket, rand, s.wallet).unwrap().ticket_hash;
        w.advance(10);
        let mut close = w.close_receipt_instruction(&hash);
        close.rent_to = stranger;
        assert_eq!(
            w.pay(&[s.key, stranger], Instruction::CloseReceipt(close)),
            Err(Error::RentDestination)
        );
    }
}

#[test]
fn close_receipt_rejected_while_an_amount_is_owed() {
    let mut w = World::new(params());
    let (c, s, hash) = w.slashed();
    w.advance(10_000);
    assert_eq!(w.close_receipt(&hash, s.key), Err(Error::ReceiptOwed));
    w.fund(&c, 50, 0);
    w.settle(&hash).unwrap();
    assert!(w.close_receipt(&hash, s.key).is_ok());
}

#[test]
fn close_receipt_rejected_for_a_missing_or_misplaced_receipt() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (ticket, rand) = w.ticket(&c, s.key, 300, u64::MAX, 50, 60);
    let hash = w.redeem(&ticket, rand, s.wallet).unwrap().ticket_hash;
    w.advance(61);
    let good = w.close_receipt_instruction(&hash);
    let mut close = good;
    close.ticket_hash[0] ^= 1;
    assert_eq!(
        w.pay(&[s.key], Instruction::CloseReceipt(close)),
        Err(Error::ReceiptNotFound)
    );
    let mut close = good;
    close.receipt[0] ^= 1;
    assert_eq!(
        w.pay(&[s.key], Instruction::CloseReceipt(close)),
        Err(Error::ReceiptAddress)
    );
}

// -------------------------------------------------------------------
// Transactions.
// -------------------------------------------------------------------

#[test]
fn several_tickets_redeem_in_one_transaction() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let mut instructions = Vec::new();
    for face in [100, 200, 300] {
        let (ticket, rand) = w.winner(&c, s.key, face);
        instructions.extend(w.redeem_tx(&ticket, rand, s.wallet).instructions);
    }
    let outcomes = w.run(&Transaction::new(&[s.key], instructions)).unwrap();
    assert_eq!(outcomes.len(), 6);
    assert_eq!(w.ledger.balance(&s.wallet), 600);
    assert_eq!(w.ledger.receipts().len(), 3);
}

#[test]
fn a_transaction_that_fails_partway_leaves_nothing_behind() {
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let (good, rand1) = w.winner(&c, s.key, 100);
    let (loser, rand2) = w.ticket(&c, s.key, 100, 0, 1_000, 2_000);
    let mut instructions = w.redeem_tx(&good, rand1, s.wallet).instructions;
    instructions.extend(w.redeem_tx(&loser, rand2, s.wallet).instructions);
    let before = w.ledger.clone();
    let failed = w
        .run(&Transaction::new(&[s.key], instructions))
        .unwrap_err();
    assert_eq!((failed.index, failed.error), (3, Error::NotAWinner));
    assert!(w.ledger == before);
    assert_eq!(w.ledger.balance(&s.wallet), 0);
    // The good ticket is still redeemable by itself.
    assert!(w.redeem(&good, rand1, s.wallet).is_ok());
}

#[test]
fn a_deposit_can_be_opened_and_funded_in_one_transaction() {
    let mut w = World::new(params());
    let c = w.customer(1, 150);
    let open = w.open_instruction(&c);
    let tx = Transaction::new(
        &[c.creator, c.owner],
        vec![
            TxInstruction::Payment(Instruction::OpenDeposit(open)),
            TxInstruction::TokenTransfer {
                from: c.wallet,
                to: open.fund,
                amount: 100,
            },
            TxInstruction::TokenTransfer {
                from: c.wallet,
                to: open.escrow,
                amount: 50,
            },
        ],
    );
    assert!(w.run(&tx).is_ok());
    assert_eq!((w.fund_of(&c), w.escrow_of(&c)), (100, 50));
}

#[test]
fn signed_messages_bind_the_ticket_to_its_creator() {
    // A ticket signed by a key other than the one named as creator.
    let mut w = World::new(params());
    let (c, s) = pair(&mut w);
    let impostor = w.customer(9, 0);
    let (mut ticket, rand) = w.winner(&c, s.key, 300);
    ticket.creator_sig = sign(&impostor.secret, &ticket.hash::<Sha2>());
    let tx = w.redeem_tx(&ticket, rand, s.wallet);
    assert_eq!(w.run(&tx).unwrap_err().error, Error::Ed25519Rejected);
}
