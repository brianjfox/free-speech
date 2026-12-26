//! Redeeming a winning ticket, settling what a redemption left owing, and
//! closing receipts.
//!
//! The rules are those of the reference model (`../model`) under its
//! default parameters. A redemption pays the ticket's payout, as decayed,
//! from the ticket fund into a token account of the recipient. If the
//! fund holds less than the payout, it pays what it holds, burns the
//! whole penalty escrow, and records the rest on the receipt as a claim
//! against the deposit. Anyone may later pay toward a claim from the
//! fund, and the deposit's owner cannot withdraw until every claim is
//! paid.
//!
//! The receipt is what prevents a second redemption. Its address is
//! derived from the ticket's hash, and it cannot be closed until the
//! ticket has expired, after which the ticket cannot be redeemed anyway.

use fsp_wire::ticket::{payout_at, wins};
use pinocchio::cpi::{Seed, Signer};
use pinocchio::error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::{AccountView, Address, ProgramResult};
use pinocchio_token::instructions::{Burn, Transfer};
use pinocchio_token::state::Account as TokenAccount;

use crate::deposit::{create_at, is_vacant, load, store};
use crate::instruction::{PaymentError, VerifyTicket};
use crate::state::{DECAY_INTERVAL_SLOTS, DEPOSIT_SEED, RECEIPT_SEED, Receipt, receipt_address};
use crate::{ChainSha256, signed_ticket_hash};

/// Reads a receipt. The account must be owned by this program.
fn load_receipt(program_id: &Address, receipt: &AccountView) -> Result<Receipt, ProgramError> {
    if !receipt.owned_by(program_id) {
        return Err(PaymentError::NotAReceipt.into());
    }
    Receipt::decode(&receipt.try_borrow()?).ok_or(PaymentError::NotAReceipt.into())
}

/// Redeems a winning ticket.
pub fn redeem(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [
        recipient,
        deposit,
        fund,
        escrow,
        mint,
        receipt,
        payout_account,
        instructions,
        system_program,
        token_program,
        ..,
    ] = accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let args = VerifyTicket::decode(data).ok_or(ProgramError::InvalidInstructionData)?;

    if !recipient.is_signer() {
        return Err(PaymentError::MissingRecipientSignature.into());
    }
    let mut record = load(program_id, deposit)?;
    if record.creator != args.creator {
        return Err(PaymentError::WrongDeposit.into());
    }
    if token_program.address() != &pinocchio_token::ID {
        return Err(PaymentError::TokenProgram.into());
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(PaymentError::SystemProgram.into());
    }
    if fund.address().as_array() != &record.fund {
        return Err(PaymentError::FundAddress.into());
    }
    if escrow.address().as_array() != &record.escrow {
        return Err(PaymentError::EscrowAddress.into());
    }
    if mint.address().as_array() != &record.mint {
        return Err(PaymentError::MintAddress.into());
    }
    // Paying the fund to itself would move nothing and count as paid.
    // Paying into the escrow would be burned in this same instruction
    // when the fund falls short.
    if payout_account.address() == fund.address() || payout_account.address() == escrow.address() {
        return Err(PaymentError::PayoutAccountIsDepositAccount.into());
    }
    {
        let paid_to = TokenAccount::from_account_view(payout_account)?;
        if paid_to.mint().as_array() != &record.mint {
            return Err(PaymentError::PayoutAccountMint.into());
        }
        if paid_to.owner() != recipient.address() {
            return Err(PaymentError::PayoutAccountOwner.into());
        }
    }

    // The hash, and the creator's signature over it.
    let (ticket, hash) = signed_ticket_hash(program_id, recipient, instructions, &args)?;
    let (receipt_at, receipt_bump) = receipt_address(program_id, &hash);
    if receipt.address() != &receipt_at {
        return Err(PaymentError::ReceiptAddress.into());
    }
    let slot = Clock::get()?.slot;
    if slot > ticket.expiry {
        return Err(PaymentError::Expired.into());
    }
    if !is_vacant(receipt) {
        return Err(PaymentError::AlreadyRedeemed.into());
    }
    if !wins::<ChainSha256>(&hash, &args.rand, ticket.win_prob) {
        return Err(PaymentError::NotAWinner.into());
    }

    // The payout, and what the fund can pay of it.
    let payout = payout_at(
        ticket.face_value,
        ticket.decay_start,
        DECAY_INTERVAL_SLOTS,
        slot,
    );
    let fund_held = TokenAccount::from_account_view(fund)?.amount();
    let slashed = fund_held < payout;
    let paid = payout.min(fund_held);
    let owed = payout - paid;
    record.claims = record
        .claims
        .checked_add(owed)
        .ok_or(PaymentError::ClaimsOverflow)?;

    // The receipt, paid for by the recipient.
    let bump = [receipt_bump];
    let seeds = [
        Seed::from(RECEIPT_SEED),
        Seed::from(&hash),
        Seed::from(&bump),
    ];
    create_at(
        receipt,
        recipient,
        Receipt::LEN,
        program_id,
        &Signer::from(&seeds[..]),
    )?;
    let written = Receipt {
        creator: ticket.creator,
        payout_account: payout_account.address().to_bytes(),
        payer: recipient.address().to_bytes(),
        expiry: ticket.expiry,
        owed,
    };
    receipt.try_borrow_mut()?.copy_from_slice(&written.encode());
    store(deposit, &record)?;

    // The tokens.
    let bump = [record.bump];
    let seeds = [
        Seed::from(DEPOSIT_SEED),
        Seed::from(&record.creator),
        Seed::from(&bump),
    ];
    let signer = [Signer::from(&seeds[..])];
    if paid > 0 {
        Transfer::new(fund, payout_account, deposit, paid).invoke_signed(&signer)?;
    }
    if slashed {
        // A customer whose fund cannot cover a winning ticket has issued
        // more than it deposited. The whole escrow is destroyed. It is
        // not paid to the seller, who could otherwise profit by colluding
        // with a customer, or to anyone else.
        let held = TokenAccount::from_account_view(escrow)?.amount();
        if held > 0 {
            Burn::new(escrow, mint, deposit, held).invoke_signed(&signer)?;
        }
    }
    Ok(())
}

/// Pays toward a claim from the ticket fund.
pub fn settle_claim(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [receipt, deposit, fund, payout_account, token_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut owing = load_receipt(program_id, receipt)?;
    if owing.owed == 0 {
        return Err(PaymentError::NothingOwed.into());
    }
    let mut record = load(program_id, deposit)?;
    if record.creator != owing.creator {
        return Err(PaymentError::ReceiptDeposit.into());
    }
    if token_program.address() != &pinocchio_token::ID {
        return Err(PaymentError::TokenProgram.into());
    }
    if fund.address().as_array() != &record.fund {
        return Err(PaymentError::FundAddress.into());
    }
    if payout_account.address().as_array() != &owing.payout_account {
        return Err(PaymentError::PayoutAccountMismatch.into());
    }
    let paid = owing
        .owed
        .min(TokenAccount::from_account_view(fund)?.amount());
    if paid == 0 {
        return Err(PaymentError::FundEmpty.into());
    }

    owing.owed -= paid;
    record.claims = record.claims.saturating_sub(paid);
    receipt.try_borrow_mut()?.copy_from_slice(&owing.encode());
    store(deposit, &record)?;

    let bump = [record.bump];
    let seeds = [
        Seed::from(DEPOSIT_SEED),
        Seed::from(&record.creator),
        Seed::from(&bump),
    ];
    Transfer::new(fund, payout_account, deposit, paid).invoke_signed(&[Signer::from(&seeds[..])])
}

/// Closes a receipt and returns its storage deposit to the recipient who
/// paid it.
pub fn close_receipt(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [payer, receipt, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let closing = load_receipt(program_id, receipt)?;
    // While the ticket could still be redeemed, the receipt is the only
    // thing that says it already has been.
    if Clock::get()?.slot <= closing.expiry {
        return Err(PaymentError::ReceiptNotExpired.into());
    }
    if closing.owed > 0 {
        return Err(PaymentError::ReceiptOwed.into());
    }
    if !payer.is_signer() || payer.address().as_array() != &closing.payer {
        return Err(PaymentError::MissingPayerSignature.into());
    }
    let lamports = payer
        .lamports()
        .checked_add(receipt.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    payer.set_lamports(lamports);
    receipt.set_lamports(0);
    receipt.close()
}
