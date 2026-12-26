//! Deposits: opening one, and withdrawing from it.
//!
//! The rules are those of the reference model (`../model`), under its
//! default parameters: a request names amounts, can be canceled, and is
//! refused while another is pending; completion waits out the delay and
//! is refused while claims are outstanding; only the original token
//! program is accepted, and wrapped SOL is not.

use pinocchio::cpi::{Seed, Signer};
use pinocchio::error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::sysvars::rent::Rent;
use pinocchio::{AccountView, Address, ProgramResult};
use pinocchio_system::instructions::{Allocate, Assign, Transfer as SystemTransfer};
use pinocchio_token::instructions::{InitializeAccount3, Transfer};
use pinocchio_token::state::{Account as TokenAccount, Mint};

use crate::instruction::PaymentError;
use crate::state::{
    DEPOSIT_SEED, Deposit, ESCROW_SEED, FUND_SEED, PendingWithdrawal, WITHDRAWAL_DELAY_SLOTS,
    deposit_address, escrow_address, fund_address,
};

/// The wrapped SOL mint. A deposit may not hold it: slashing burns
/// tokens, and wrapped SOL cannot be burned in the sense the design
/// intends.
pub const WRAPPED_SOL_MINT: Address =
    Address::from_str_const("So11111111111111111111111111111111111111112");

/// Length of a token account of the original token program.
const TOKEN_ACCOUNT_LEN: usize = 165;

/// Makes the account at a program-derived address ready for use: rent
/// exempt, of the given size, and assigned to `owner`.
///
/// The address may already hold lamports, since anyone can send lamports
/// anywhere. That must not prevent the account's creation, so the three
/// steps are taken separately instead of by the system program's single
/// create instruction, which refuses an address with a balance.
pub(crate) fn create_at(
    account: &AccountView,
    payer: &AccountView,
    space: usize,
    owner: &Address,
    signer: &Signer,
) -> ProgramResult {
    let needed = Rent::get()?.try_minimum_balance(space)?;
    let short = needed.saturating_sub(account.lamports());
    if short > 0 {
        SystemTransfer {
            from: payer,
            to: account,
            lamports: short,
        }
        .invoke()?;
    }
    let signers = core::slice::from_ref(signer);
    Allocate {
        account,
        space: space as u64,
    }
    .invoke_signed(signers)?;
    Assign { account, owner }.invoke_signed(signers)
}

/// Whether nothing has been made at this address yet.
pub(crate) fn is_vacant(account: &AccountView) -> bool {
    account.owned_by(&pinocchio_system::ID) && account.is_data_empty()
}

/// Opens a deposit.
pub fn open(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [
        payer,
        creator,
        owner,
        deposit,
        fund,
        escrow,
        mint,
        system_program,
        token_program,
        ..,
    ] = accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }

    // Both keys sign, so that no one can open a deposit for a creator key
    // they do not hold and name themselves its owner.
    if !creator.is_signer() {
        return Err(PaymentError::MissingCreatorSignature.into());
    }
    if !owner.is_signer() {
        return Err(PaymentError::MissingOwnerSignature.into());
    }
    if !payer.is_signer() {
        return Err(PaymentError::MissingPayerSignature.into());
    }

    if system_program.address() != &pinocchio_system::ID {
        return Err(PaymentError::SystemProgram.into());
    }
    if token_program.address() != &pinocchio_token::ID || !mint.owned_by(&pinocchio_token::ID) {
        return Err(PaymentError::TokenProgram.into());
    }
    if mint.address() == &WRAPPED_SOL_MINT {
        return Err(PaymentError::MintNotAllowed.into());
    }
    // An initialized mint, not some other account of the token program.
    if !Mint::from_account_view(mint)?.is_initialized() {
        return Err(PaymentError::MintNotAllowed.into());
    }

    let (deposit_at, deposit_bump) = deposit_address(program_id, creator.address().as_array());
    if deposit.address() != &deposit_at {
        return Err(PaymentError::DepositAddress.into());
    }
    let (fund_at, fund_bump) = fund_address(program_id, &deposit_at);
    if fund.address() != &fund_at {
        return Err(PaymentError::FundAddress.into());
    }
    let (escrow_at, escrow_bump) = escrow_address(program_id, &deposit_at);
    if escrow.address() != &escrow_at {
        return Err(PaymentError::EscrowAddress.into());
    }
    if !is_vacant(deposit) || !is_vacant(fund) || !is_vacant(escrow) {
        return Err(PaymentError::DepositExists.into());
    }

    // The two token accounts, each owned by the deposit record's address,
    // so that only this program can move what they hold.
    for (account, seed, bump) in [
        (&*fund, FUND_SEED, fund_bump),
        (&*escrow, ESCROW_SEED, escrow_bump),
    ] {
        let bump = [bump];
        let seeds = [
            Seed::from(seed),
            Seed::from(deposit_at.as_array()),
            Seed::from(&bump),
        ];
        create_at(
            account,
            payer,
            TOKEN_ACCOUNT_LEN,
            &pinocchio_token::ID,
            &Signer::from(&seeds[..]),
        )?;
        InitializeAccount3::new(account, mint, &deposit_at).invoke()?;
    }

    // The record itself.
    let bump = [deposit_bump];
    let seeds = [
        Seed::from(DEPOSIT_SEED),
        Seed::from(creator.address().as_array()),
        Seed::from(&bump),
    ];
    create_at(
        deposit,
        payer,
        Deposit::LEN,
        program_id,
        &Signer::from(&seeds[..]),
    )?;
    let record = Deposit {
        bump: deposit_bump,
        creator: *creator.address().as_array(),
        owner: *owner.address().as_array(),
        mint: *mint.address().as_array(),
        fund: fund_at.to_bytes(),
        escrow: escrow_at.to_bytes(),
        claims: 0,
        pending: None,
    };
    deposit.try_borrow_mut()?.copy_from_slice(&record.encode());
    Ok(())
}

/// Reads a deposit record. The account must be owned by this program,
/// which alone can have written it.
pub(crate) fn load(program_id: &Address, deposit: &AccountView) -> Result<Deposit, ProgramError> {
    if !deposit.owned_by(program_id) {
        return Err(PaymentError::NotADeposit.into());
    }
    Deposit::decode(&deposit.try_borrow()?).ok_or(PaymentError::NotADeposit.into())
}

/// Reads a deposit record and requires its owner key's signature.
fn load_as_owner(
    program_id: &Address,
    owner: &AccountView,
    deposit: &AccountView,
) -> Result<Deposit, ProgramError> {
    let record = load(program_id, deposit)?;
    if !owner.is_signer() || owner.address().as_array() != &record.owner {
        return Err(PaymentError::MissingOwnerSignature.into());
    }
    Ok(record)
}

pub(crate) fn store(deposit: &mut AccountView, record: &Deposit) -> ProgramResult {
    deposit.try_borrow_mut()?.copy_from_slice(&record.encode());
    Ok(())
}

/// Records a withdrawal request.
pub fn request_withdrawal(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [owner, deposit, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let Ok(data): Result<&[u8; 16], _> = data.try_into() else {
        return Err(ProgramError::InvalidInstructionData);
    };
    let mut amount = [0u8; 8];
    amount.copy_from_slice(&data[..8]);
    let from_fund = u64::from_le_bytes(amount);
    amount.copy_from_slice(&data[8..]);
    let from_escrow = u64::from_le_bytes(amount);

    let mut record = load_as_owner(program_id, owner, deposit)?;
    if from_fund == 0 && from_escrow == 0 {
        return Err(PaymentError::NothingRequested.into());
    }
    if record.pending.is_some() {
        return Err(PaymentError::WithdrawalPending.into());
    }
    let unlock_slot = Clock::get()?
        .slot
        .checked_add(WITHDRAWAL_DELAY_SLOTS)
        .ok_or(PaymentError::SlotOverflow)?;
    record.pending = Some(PendingWithdrawal {
        fund: from_fund,
        escrow: from_escrow,
        unlock_slot,
    });
    store(deposit, &record)
}

/// Cancels the pending withdrawal request.
pub fn cancel_withdrawal(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [owner, deposit, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut record = load_as_owner(program_id, owner, deposit)?;
    if record.pending.take().is_none() {
        return Err(PaymentError::NoWithdrawalPending.into());
    }
    store(deposit, &record)
}

/// Completes the pending withdrawal.
pub fn complete_withdrawal(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [owner, deposit, fund, escrow, destination, token_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut record = load_as_owner(program_id, owner, deposit)?;
    if token_program.address() != &pinocchio_token::ID {
        return Err(PaymentError::TokenProgram.into());
    }
    if fund.address().as_array() != &record.fund {
        return Err(PaymentError::FundAddress.into());
    }
    if escrow.address().as_array() != &record.escrow {
        return Err(PaymentError::EscrowAddress.into());
    }
    let pending = record
        .pending
        .take()
        .ok_or(PaymentError::NoWithdrawalPending)?;
    if Clock::get()?.slot < pending.unlock_slot {
        return Err(PaymentError::WithdrawalLocked.into());
    }
    if record.claims > 0 {
        return Err(PaymentError::ClaimsOutstanding.into());
    }
    // Paying an account into itself would count as a withdrawal while
    // moving nothing.
    if destination.address() == fund.address() || destination.address() == escrow.address() {
        return Err(PaymentError::DestinationIsDepositAccount.into());
    }

    // What was asked for, or what is held if that is less.
    let from_fund = pending
        .fund
        .min(TokenAccount::from_account_view(fund)?.amount());
    let from_escrow = pending
        .escrow
        .min(TokenAccount::from_account_view(escrow)?.amount());

    // The record is settled before any tokens move.
    store(deposit, &record)?;

    let bump = [record.bump];
    let seeds = [
        Seed::from(DEPOSIT_SEED),
        Seed::from(&record.creator),
        Seed::from(&bump),
    ];
    let signer = [Signer::from(&seeds[..])];
    // The token program refuses a destination of another mint.
    for (from, amount) in [(&*fund, from_fund), (&*escrow, from_escrow)] {
        if amount > 0 {
            Transfer::new(from, destination, deposit, amount).invoke_signed(&signer)?;
        }
    }
    Ok(())
}
