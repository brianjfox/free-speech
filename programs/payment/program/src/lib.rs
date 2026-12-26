//! The Free Speech payment program.
//!
//! The program holds customers' deposits, pays winning tickets from them,
//! and punishes a customer whose deposit cannot cover a winner
//! (whitepaper Section 7.5 and Appendix D).
//!
//! - [`deposit`] opens deposits and handles withdrawals.
//! - [`redeem`] redeems tickets, settles claims, and closes receipts.
//! - [`sigcheck`] is how the program learns from the transaction that the
//!   built-in Ed25519 program checked the creator's signature.
//!
//! It is unreviewed, its parameters are provisional, and it has run only
//! in a test virtual machine, on a local validator, and on devnet.
//! [`instruction::VERIFY_TICKET`] is a trial instruction that changes
//! nothing, kept for its tests of [`sigcheck`] under the `trial` feature
//! and left out of a program built for a cluster.
//!
//! The rules are those of the reference model in `../model`, which is the
//! place to read them first.

// Off the chain the crate links the standard library, which supplies what
// the entrypoint supplies on it.
#![cfg_attr(target_os = "solana", no_std)]

pub mod deposit;
pub mod instruction;
pub mod redeem;
pub mod sigcheck;
pub mod state;

use fsp_wire::hash::{Digest, Sha256};
use pinocchio::error::ProgramError;
#[cfg(feature = "trial")]
use pinocchio::sysvars::Sysvar;
#[cfg(feature = "trial")]
use pinocchio::sysvars::clock::Clock;
use pinocchio::sysvars::instructions::Instructions;
use pinocchio::{AccountView, Address, ProgramResult};

use crate::instruction::{PaymentError, VerifyTicket};

/// SHA-256 by the Solana system call on the chain, and in software off it.
#[derive(Debug, Clone, Copy)]
pub struct ChainSha256;

impl Sha256 for ChainSha256 {
    fn hashv(parts: &[&[u8]]) -> Digest {
        solana_sha256_hasher::hashv(parts).to_bytes()
    }
}

#[cfg(feature = "bpf-entrypoint")]
mod entrypoint {
    #![allow(unsafe_code)]
    pinocchio::program_entrypoint!(super::process_instruction);
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

/// Runs one instruction.
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    match data.split_first() {
        Some((&instruction::OPEN_DEPOSIT, rest)) => deposit::open(program_id, accounts, rest),
        Some((&instruction::REQUEST_WITHDRAWAL, rest)) => {
            deposit::request_withdrawal(program_id, accounts, rest)
        }
        Some((&instruction::CANCEL_WITHDRAWAL, rest)) => {
            deposit::cancel_withdrawal(program_id, accounts, rest)
        }
        Some((&instruction::COMPLETE_WITHDRAWAL, rest)) => {
            deposit::complete_withdrawal(program_id, accounts, rest)
        }
        Some((&instruction::REDEEM, rest)) => redeem::redeem(program_id, accounts, rest),
        Some((&instruction::SETTLE_CLAIM, rest)) => {
            redeem::settle_claim(program_id, accounts, rest)
        }
        Some((&instruction::CLOSE_RECEIPT, rest)) => {
            redeem::close_receipt(program_id, accounts, rest)
        }
        #[cfg(feature = "trial")]
        Some((&instruction::VERIFY_TICKET, rest)) => verify_ticket(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// The first two verifications of Appendix D.6: computes the ticket's
/// hash from the program's own address and the recipient who signed, and
/// confirms from the transaction that the creator signed that hash.
///
/// The caller must already have required the recipient's signature. The
/// recipient is not an argument of the ticket: it is whoever signed, so a
/// ticket made out to another cannot be presented.
///
/// The instruction consulted is the one before the instruction of the
/// transaction now being executed. If another program has called this
/// one, that is still the instruction before the caller's, and still
/// proves that the creator signed this hash.
pub(crate) fn signed_ticket_hash(
    program_id: &Address,
    recipient: &AccountView,
    instructions: &AccountView,
    args: &VerifyTicket,
) -> Result<(fsp_wire::ticket::Ticket, Digest), ProgramError> {
    let ticket = args.ticket::<ChainSha256>(program_id.as_array(), recipient.address().as_array());
    let hash = ticket.hash::<ChainSha256>();

    // The conversion refuses any account but the instructions sysvar.
    let instructions = Instructions::try_from(instructions)?;
    let previous = instructions
        .load_current_index()
        .checked_sub(1)
        .ok_or(PaymentError::NoSignatureCheck)?;
    let check = instructions.load_instruction_at(previous as usize)?;
    sigcheck::inspect(
        check.get_program_id().as_array(),
        check.get_instruction_data(),
        &ticket.creator,
        &hash,
    )?;
    Ok((ticket, hash))
}

/// The trial instruction: the four verifications of Appendix D.6, and no
/// more.
#[cfg(feature = "trial")]
fn verify_ticket(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [recipient, instructions, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let args = VerifyTicket::decode(data).ok_or(ProgramError::InvalidInstructionData)?;
    if !recipient.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (ticket, hash) = signed_ticket_hash(program_id, recipient, instructions, &args)?;
    if !fsp_wire::ticket::wins::<ChainSha256>(&hash, &args.rand, ticket.win_prob) {
        return Err(PaymentError::NotAWinner.into());
    }
    if Clock::get()?.slot > ticket.expiry {
        return Err(PaymentError::Expired.into());
    }
    Ok(())
}
