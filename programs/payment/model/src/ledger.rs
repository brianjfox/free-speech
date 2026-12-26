//! The state the program keeps and the outcome of each instruction.
//!
//! A [`Ledger`] is one deployment of the payment program together with as
//! much of its surroundings as its rules touch: token accounts and mints,
//! lamport balances, and the current slot. Each instruction is a method
//! that checks every rule before it changes anything, so an instruction
//! that fails leaves the ledger as it was. [`Ledger::execute`] runs a whole
//! transaction with the same guarantee.

use std::collections::BTreeMap;

use fsp_wire::hash::{Digest, Sha2};
use fsp_wire::ticket::{payout_at, wins};

use crate::error::{Error, TxError};
use crate::instruction::{
    CancelWithdrawal, CloseDeposit, CloseReceipt, CompleteWithdrawal, ED25519_PROGRAM, Instruction,
    Key, NEWER_TOKEN_PROGRAM, OpenDeposit, Outcome, Redeem, Redeemed, RequestWithdrawal,
    SettleClaim, SignatureCheck, Signers, TOKEN_PROGRAM, Transaction, TxInstruction,
    WRAPPED_SOL_MINT, WithdrawalRequest, deposit_address, escrow_address, fund_address,
    receipt_address,
};
use crate::params::{
    DecayFloor, Params, PayoutDestination, ReceiptCloser, SecondRequest, SignatureCheckLocation,
    TokenPrograms, WithdrawalAmounts,
};

/// The built-in Ed25519 program's part in a transaction: deciding whether
/// a signature is valid.
///
/// The model never verifies a signature for the payment program. It asks
/// this once for each well-formed Ed25519 instruction in a transaction,
/// as the chain would, and fails the transaction on a `false`.
pub trait Ed25519Verifier {
    /// Whether `signature` is a valid signature of `message` under
    /// `public_key`.
    fn verify(&self, public_key: &Key, message: &[u8], signature: &[u8; 64]) -> bool;
}

/// A verifier that finds every signature valid. For callers that take
/// "the signature check passed" as given.
#[derive(Debug, Clone, Copy, Default)]
pub struct AssumeValid;

impl Ed25519Verifier for AssumeValid {
    fn verify(&self, _: &Key, _: &[u8], _: &[u8; 64]) -> bool {
        true
    }
}

/// A token mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mint {
    /// The token program the mint belongs to.
    pub token_program: Key,
    /// Tokens ever minted.
    pub minted: u64,
    /// Tokens burned.
    pub burned: u64,
}

/// What kind of token account this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// An ordinary account. Its owner's signature moves its tokens.
    Wallet,
    /// The ticket fund of the deposit record at this address.
    Fund(Key),
    /// The penalty escrow of the deposit record at this address.
    Escrow(Key),
}

/// A token account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenAccount {
    /// The token it holds.
    pub mint: Key,
    /// The key that controls it. For a fund or an escrow this is the
    /// deposit record's address, for which no private key exists.
    pub owner: Key,
    /// Whether it is a wallet or belongs to a deposit.
    pub holder: Holder,
    /// Its balance in base units.
    pub balance: u64,
}

/// A recorded withdrawal request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingWithdrawal {
    /// What was asked for.
    pub request: WithdrawalRequest,
    /// The slot at which the request was recorded.
    pub requested_slot: u64,
    /// The first slot at which it can be completed.
    pub unlock_slot: u64,
}

/// A deposit record (Appendix D.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deposit {
    /// The ticket key.
    pub creator: Key,
    /// The key that alone can withdraw and close.
    pub owner: Key,
    /// The token the deposit holds.
    pub mint: Key,
    /// The record's own address.
    pub address: Key,
    /// Address of the ticket fund.
    pub fund: Key,
    /// Address of the penalty escrow.
    pub escrow: Key,
    /// The pending withdrawal, if any.
    pub pending: Option<PendingWithdrawal>,
    /// The total of outstanding claims.
    pub claims: u64,
    /// Lamports held as the storage deposit of the record and its two
    /// token accounts.
    pub rent: u64,
}

/// A receipt (Appendix D.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    /// The receipt's own address.
    pub address: Key,
    /// The creator key of the deposit the ticket was drawn on.
    pub creator: Key,
    /// The ticket's expiry slot.
    pub expiry: u64,
    /// The token account the ticket pays to.
    pub payout_account: Key,
    /// The amount still owed.
    pub owed: u64,
    /// Who paid the storage deposit and gets it back.
    pub payer: Key,
    /// Lamports held as the storage deposit.
    pub rent: u64,
}

/// Where the tokens that ever entered a deposit went.
///
/// This is bookkeeping for the invariants. The program stores none of it.
/// It is kept under the deposit record's address and survives the closing
/// and reopening of the deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DepositTotals {
    /// Tokens that entered the ticket fund.
    pub fund_in: u128,
    /// Paid from the fund at redemption.
    pub paid_at_redemption: u128,
    /// Paid from the fund in settlement of claims.
    pub paid_by_settlement: u128,
    /// Left the fund by completed withdrawals.
    pub fund_withdrawn: u128,
    /// Tokens that entered the penalty escrow.
    pub escrow_in: u128,
    /// Burned from the escrow by slashes.
    pub burned: u128,
    /// Left the escrow by completed withdrawals.
    pub escrow_withdrawn: u128,
    /// Tokens that left either account in a way the rules do not allow.
    /// The model has no code path that should ever add to this.
    pub irregular: u128,
}

/// What happened to one ticket.
///
/// Bookkeeping for the invariants, like [`DepositTotals`]. It outlives the
/// receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketHistory {
    /// The creator key of the deposit it was drawn on.
    pub creator: Key,
    /// The face value.
    pub face_value: u64,
    /// The payout as computed at redemption.
    pub payout: u64,
    /// Paid at redemption.
    pub paid_at_redemption: u64,
    /// Paid since, by settlement.
    pub paid_by_settlement: u64,
    /// How many times it has been redeemed. More than one is a fault.
    pub redemptions: u32,
}

/// Bookkeeping the program does not keep, recorded so that the invariants
/// of Section 6 of the plan can be checked from the state alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Audit {
    /// Token flows per deposit, by deposit record address.
    pub deposits: BTreeMap<Key, DepositTotals>,
    /// Every ticket ever redeemed, by ticket hash.
    pub tickets: BTreeMap<Digest, TicketHistory>,
    /// Lamports ever given out by [`Ledger::airdrop`].
    pub lamports_issued: u128,
}

/// Why tokens are leaving an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Transfer,
    Redemption,
    Settlement,
    Withdrawal,
}

/// A function called after each instruction of a transaction that
/// succeeds, with the ledger before it, the ledger after it, its index,
/// and its outcome.
pub type Observer<'a> = dyn FnMut(&Ledger, &Ledger, usize, &Outcome) + 'a;

/// One deployment of the payment program and its surroundings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub(crate) program_id: Key,
    pub(crate) params: Params,
    pub(crate) slot: u64,
    pub(crate) mints: BTreeMap<Key, Mint>,
    pub(crate) tokens: BTreeMap<Key, TokenAccount>,
    pub(crate) lamports: BTreeMap<Key, u64>,
    pub(crate) deposits: BTreeMap<Key, Deposit>,
    pub(crate) receipts: BTreeMap<Digest, Receipt>,
    pub(crate) audit: Audit,
}

impl Ledger {
    /// An empty ledger for the program at `program_id`, at slot zero.
    pub fn new(program_id: Key, params: Params) -> Self {
        Self {
            program_id,
            params,
            slot: 0,
            mints: BTreeMap::new(),
            tokens: BTreeMap::new(),
            lamports: BTreeMap::new(),
            deposits: BTreeMap::new(),
            receipts: BTreeMap::new(),
            audit: Audit::default(),
        }
    }

    // ---------------------------------------------------------------
    // Reading the state.
    // ---------------------------------------------------------------

    /// The program's address.
    pub fn program_id(&self) -> &Key {
        &self.program_id
    }

    /// The parameters in force.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The current slot.
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// The mints, by address.
    pub fn mints(&self) -> &BTreeMap<Key, Mint> {
        &self.mints
    }

    /// The token accounts, by address.
    pub fn token_accounts(&self) -> &BTreeMap<Key, TokenAccount> {
        &self.tokens
    }

    /// The balance of the token account at `address`, or zero if there is
    /// none.
    pub fn balance(&self, address: &Key) -> u64 {
        self.tokens.get(address).map_or(0, |a| a.balance)
    }

    /// The lamports `key` holds outside any storage deposit.
    pub fn lamports(&self, key: &Key) -> u64 {
        self.lamports.get(key).copied().unwrap_or(0)
    }

    /// All lamport balances outside storage deposits.
    pub fn lamport_balances(&self) -> &BTreeMap<Key, u64> {
        &self.lamports
    }

    /// The deposits, by creator key.
    pub fn deposits(&self) -> &BTreeMap<Key, Deposit> {
        &self.deposits
    }

    /// The deposit of `creator`, if it is open.
    pub fn deposit(&self, creator: &Key) -> Option<&Deposit> {
        self.deposits.get(creator)
    }

    /// The receipts, by ticket hash.
    pub fn receipts(&self) -> &BTreeMap<Digest, Receipt> {
        &self.receipts
    }

    /// The receipt for `ticket_hash`, if it exists.
    pub fn receipt(&self, ticket_hash: &Digest) -> Option<&Receipt> {
        self.receipts.get(ticket_hash)
    }

    /// Tokens of `mint` burned so far.
    pub fn burned(&self, mint: &Key) -> u64 {
        self.mints.get(mint).map_or(0, |m| m.burned)
    }

    /// The bookkeeping kept for the invariants.
    pub fn audit(&self) -> &Audit {
        &self.audit
    }

    /// What a winning ticket with these terms would pay if redeemed at the
    /// current slot, before the fund's balance is considered.
    pub fn payout(&self, face_value: u64, decay_start: u64) -> u64 {
        let slot = match self.params.decay_floor {
            DecayFloor::Zero => self.slot,
            // Past the last allowed halving the payout stops falling, so
            // the slot is held at the one where that halving took effect.
            DecayFloor::AfterHalvings(most) => self.slot.min(
                decay_start
                    .saturating_add(self.params.decay_interval.saturating_mul(u64::from(most))),
            ),
        };
        payout_at(face_value, decay_start, self.params.decay_interval, slot)
    }

    // ---------------------------------------------------------------
    // The surroundings: not program instructions.
    // ---------------------------------------------------------------

    /// Moves time forward by `slots`.
    pub fn advance_slots(&mut self, slots: u64) {
        self.slot = self.slot.saturating_add(slots);
    }

    /// Gives `key` lamports from nowhere.
    pub fn airdrop(&mut self, key: Key, lamports: u64) {
        let balance = self.lamports.entry(key).or_insert(0);
        let added = lamports.min(u64::MAX - *balance);
        *balance += added;
        self.audit.lamports_issued += u128::from(added);
    }

    /// Creates a mint belonging to `token_program`. Returns `false` if the
    /// address is taken.
    pub fn create_mint(&mut self, mint: Key, token_program: Key) -> bool {
        if self.mints.contains_key(&mint) {
            return false;
        }
        self.mints.insert(
            mint,
            Mint {
                token_program,
                minted: 0,
                burned: 0,
            },
        );
        true
    }

    /// Creates an empty wallet token account. Returns `false` if the
    /// address is taken or the mint does not exist.
    pub fn create_token_account(&mut self, address: Key, owner: Key, mint: Key) -> bool {
        if self.tokens.contains_key(&address) || !self.mints.contains_key(&mint) {
            return false;
        }
        self.tokens.insert(
            address,
            TokenAccount {
                mint,
                owner,
                holder: Holder::Wallet,
                balance: 0,
            },
        );
        true
    }

    /// Mints new tokens into the account at `address`. Returns `false` if
    /// there is no such account or the mint's total would not fit in 64
    /// bits.
    pub fn mint_to(&mut self, address: &Key, amount: u64) -> bool {
        let Some(account) = self.tokens.get(address) else {
            return false;
        };
        let Some(mint) = self.mints.get_mut(&account.mint) else {
            return false;
        };
        let Some(minted) = mint.minted.checked_add(amount) else {
            return false;
        };
        mint.minted = minted;
        self.credit(address, amount);
        true
    }

    /// An ordinary token transfer. This is how a deposit is funded
    /// (PGM-2): anyone may send tokens to a ticket fund or a penalty
    /// escrow. Nothing leaves one this way, because no key can sign for a
    /// program-derived address.
    pub fn token_transfer(
        &mut self,
        signers: &Signers,
        from: &Key,
        to: &Key,
        amount: u64,
    ) -> Result<(), Error> {
        let source = self.tokens.get(from).ok_or(Error::TokenAccountNotFound)?;
        let target = self.tokens.get(to).ok_or(Error::TokenAccountNotFound)?;
        if source.holder != Holder::Wallet {
            return Err(Error::ProgramControlledAccount);
        }
        if !signers.contains(&source.owner) {
            return Err(Error::MissingTokenOwnerSignature);
        }
        if source.mint != target.mint {
            return Err(Error::TokenMintMismatch);
        }
        if source.balance < amount {
            return Err(Error::InsufficientTokens);
        }
        self.move_tokens(from, to, amount, Flow::Transfer);
        Ok(())
    }

    // ---------------------------------------------------------------
    // Transactions.
    // ---------------------------------------------------------------

    /// Runs a transaction. All of it takes effect or none of it does.
    pub fn execute(
        &mut self,
        tx: &Transaction,
        verifier: &dyn Ed25519Verifier,
    ) -> Result<Vec<Outcome>, TxError> {
        self.execute_observed(tx, verifier, None)
    }

    /// Reports what [`Ledger::execute`] would return, without changing
    /// anything (PGM-15).
    pub fn simulate(
        &self,
        tx: &Transaction,
        verifier: &dyn Ed25519Verifier,
    ) -> Result<Vec<Outcome>, TxError> {
        self.clone().execute(tx, verifier)
    }

    /// Runs a transaction as [`Ledger::execute`] does, calling `observer`
    /// after each instruction that succeeds. If a later instruction fails,
    /// what the observer saw is undone with everything else.
    pub fn execute_observed(
        &mut self,
        tx: &Transaction,
        verifier: &dyn Ed25519Verifier,
        mut observer: Option<&mut Observer<'_>>,
    ) -> Result<Vec<Outcome>, TxError> {
        // Each instruction is all-or-nothing by itself. A copy to return
        // to is needed only once an instruction that can change the state
        // is followed by another that can fail.
        let mut start: Option<Ledger> = None;
        let mut outcomes = Vec::with_capacity(tx.instructions.len());
        let mut compute_used = 0u64;
        for (index, instruction) in tx.instructions.iter().enumerate() {
            let changes_state = matches!(
                instruction,
                TxInstruction::Payment(_) | TxInstruction::TokenTransfer { .. }
            );
            if changes_state && start.is_none() && index + 1 < tx.instructions.len() {
                start = Some(self.clone());
            }
            // An instruction that cannot change the state needs no copy
            // to compare against.
            let before = (observer.is_some() && changes_state).then(|| self.clone());
            match self.step(tx, index, verifier, &mut compute_used) {
                Ok(outcome) => {
                    if let Some(observer) = observer.as_deref_mut() {
                        observer(before.as_ref().unwrap_or(self), self, index, &outcome);
                    }
                    outcomes.push(outcome);
                }
                Err(error) => {
                    if let Some(start) = start {
                        *self = start;
                    }
                    return Err(TxError { index, error });
                }
            }
        }
        Ok(outcomes)
    }

    fn step(
        &mut self,
        tx: &Transaction,
        index: usize,
        verifier: &dyn Ed25519Verifier,
        compute_used: &mut u64,
    ) -> Result<Outcome, Error> {
        match &tx.instructions[index] {
            TxInstruction::SignatureCheck(check) => {
                // Only a well-formed instruction to the built-in program
                // is put to the verifier. One that reads its inputs from
                // elsewhere is taken to pass: that is the case a crafted
                // transaction arranges, and the payment program must
                // refuse it without help.
                if check.program_id == ED25519_PROGRAM
                    && check.signature_count >= 1
                    && check.is_self_contained()
                    && !verifier.verify(&check.public_key, &check.message, &check.signature)
                {
                    return Err(Error::Ed25519Rejected);
                }
                Ok(Outcome::Outside)
            }
            TxInstruction::Other { .. } => Ok(Outcome::Outside),
            TxInstruction::TokenTransfer { from, to, amount } => {
                self.token_transfer(&tx.signers, from, to, *amount)?;
                Ok(Outcome::Outside)
            }
            TxInstruction::Payment(instruction) => {
                *compute_used =
                    compute_used.saturating_add(self.params.compute_units_per_instruction);
                if *compute_used > tx.compute_limit {
                    return Err(Error::ComputeExhausted);
                }
                let consulted = match instruction {
                    Instruction::Redeem(redeem) => self.consulted(tx, index, redeem),
                    _ => None,
                };
                self.apply(&tx.signers, consulted, instruction)
            }
        }
    }

    /// The instruction a redeem instruction at `index` looks to for its
    /// signature check, if there is one there.
    fn consulted<'a>(
        &self,
        tx: &'a Transaction,
        index: usize,
        redeem: &Redeem,
    ) -> Option<&'a TxInstruction> {
        let at = match self.params.signature_check_location {
            SignatureCheckLocation::Preceding => index.checked_sub(1)?,
            SignatureCheckLocation::NamedIndex => usize::from(redeem.signature_check_index?),
        };
        tx.instructions.get(at)
    }

    /// Runs one instruction to the payment program.
    ///
    /// `consulted` matters only to a redemption. See [`Ledger::redeem`].
    pub fn apply(
        &mut self,
        signers: &Signers,
        consulted: Option<&TxInstruction>,
        instruction: &Instruction,
    ) -> Result<Outcome, Error> {
        match instruction {
            Instruction::OpenDeposit(a) => self
                .open_deposit(signers, a)
                .map(|()| Outcome::DepositOpened),
            Instruction::CloseDeposit(a) => self
                .close_deposit(signers, a)
                .map(|rent| Outcome::DepositClosed { rent }),
            Instruction::RequestWithdrawal(a) => self
                .request_withdrawal(signers, a)
                .map(|unlock_slot| Outcome::WithdrawalRequested { unlock_slot }),
            Instruction::CancelWithdrawal(a) => self
                .cancel_withdrawal(signers, a)
                .map(|()| Outcome::WithdrawalCanceled),
            Instruction::CompleteWithdrawal(a) => {
                self.complete_withdrawal(signers, a)
                    .map(
                        |(fund_amount, escrow_amount)| Outcome::WithdrawalCompleted {
                            fund_amount,
                            escrow_amount,
                        },
                    )
            }
            Instruction::Redeem(a) => self.redeem(signers, consulted, a).map(Outcome::Redeemed),
            Instruction::SettleClaim(a) => self
                .settle_claim(a)
                .map(|(paid, still_owed)| Outcome::ClaimSettled { paid, still_owed }),
            Instruction::CloseReceipt(a) => self
                .close_receipt(signers, a)
                .map(|rent| Outcome::ReceiptClosed { rent }),
        }
    }

    // ---------------------------------------------------------------
    // Deposits (PGM-1, PGM-11).
    // ---------------------------------------------------------------

    /// Opens a deposit: a record, an empty ticket fund, and an empty
    /// penalty escrow. Both the creator key and the owner key must sign,
    /// so that no one can open a deposit for a creator key they do not
    /// hold and name themselves its owner (Appendix D.7).
    ///
    /// The whitepaper does not say whether the two keys may be the same.
    /// The model allows it: the rule that both sign is then met by one
    /// signature, and nothing else depends on their being distinct.
    pub fn open_deposit(&mut self, signers: &Signers, a: &OpenDeposit) -> Result<(), Error> {
        if !signers.contains(&a.creator) {
            return Err(Error::MissingCreatorSignature);
        }
        if !signers.contains(&a.owner) {
            return Err(Error::MissingOwnerSignature);
        }
        if !signers.contains(&a.payer) {
            return Err(Error::MissingPayerSignature);
        }
        let mint = self.mints.get(&a.mint).ok_or(Error::MintNotFound)?;
        if a.mint == WRAPPED_SOL_MINT && !self.params.wrapped_sol_allowed {
            return Err(Error::MintNotAllowed);
        }
        let accepted = a.token_program == TOKEN_PROGRAM
            || (a.token_program == NEWER_TOKEN_PROGRAM
                && self.params.token_programs == TokenPrograms::OriginalAndNewer);
        if !accepted || mint.token_program != a.token_program {
            return Err(Error::TokenProgram);
        }
        let address = deposit_address(&self.program_id, &a.creator);
        if a.deposit != address {
            return Err(Error::DepositAddress);
        }
        if a.fund != fund_address(&self.program_id, &address) {
            return Err(Error::FundAddress);
        }
        if a.escrow != escrow_address(&self.program_id, &address) {
            return Err(Error::EscrowAddress);
        }
        if self.deposits.contains_key(&a.creator)
            || self.tokens.contains_key(&a.fund)
            || self.tokens.contains_key(&a.escrow)
        {
            return Err(Error::DepositExists);
        }
        let rent = self.params.deposit_rent;
        if self.lamports(&a.payer) < rent {
            return Err(Error::InsufficientLamports);
        }

        *self.lamports.entry(a.payer).or_insert(0) -= rent;
        for (at, holder) in [
            (a.fund, Holder::Fund(address)),
            (a.escrow, Holder::Escrow(address)),
        ] {
            self.tokens.insert(
                at,
                TokenAccount {
                    mint: a.mint,
                    owner: address,
                    holder,
                    balance: 0,
                },
            );
        }
        self.deposits.insert(
            a.creator,
            Deposit {
                creator: a.creator,
                owner: a.owner,
                mint: a.mint,
                address,
                fund: a.fund,
                escrow: a.escrow,
                pending: None,
                claims: 0,
                rent,
            },
        );
        self.audit.deposits.entry(address).or_default();
        Ok(())
    }

    /// Closes a deposit that holds nothing, owes nothing, and has no
    /// withdrawal pending, and returns its storage deposit to the owner
    /// key. Returns the lamports returned.
    ///
    /// Exists only if `Params::deposit_close` is set (open point 7).
    pub fn close_deposit(&mut self, signers: &Signers, a: &CloseDeposit) -> Result<u64, Error> {
        if !self.params.deposit_close {
            return Err(Error::InstructionNotAdopted);
        }
        let deposit = *self.named_deposit(&a.creator, &a.deposit)?;
        if !signers.contains(&deposit.owner) {
            return Err(Error::MissingOwnerSignature);
        }
        if a.rent_to != deposit.owner {
            return Err(Error::RentDestination);
        }
        if deposit.claims > 0 {
            return Err(Error::ClaimsOutstanding);
        }
        if deposit.pending.is_some()
            || self.balance(&deposit.fund) > 0
            || self.balance(&deposit.escrow) > 0
        {
            return Err(Error::DepositNotEmpty);
        }

        self.deposits.remove(&a.creator);
        self.tokens.remove(&deposit.fund);
        self.tokens.remove(&deposit.escrow);
        self.pay_lamports(deposit.owner, deposit.rent);
        Ok(deposit.rent)
    }

    // ---------------------------------------------------------------
    // Withdrawal (PGM-3, PGM-17).
    // ---------------------------------------------------------------

    /// Records a withdrawal request. Only the owner key can. Returns the
    /// first slot at which the withdrawal can be completed.
    ///
    /// A request that names zero for both accounts is refused. The
    /// whitepaper does not say so. It would be a pending withdrawal that
    /// sellers see and that withdraws nothing.
    pub fn request_withdrawal(
        &mut self,
        signers: &Signers,
        a: &RequestWithdrawal,
    ) -> Result<u64, Error> {
        let deposit = *self.named_deposit(&a.creator, &a.deposit)?;
        if !signers.contains(&deposit.owner) {
            return Err(Error::MissingOwnerSignature);
        }
        match (self.params.withdrawal_amounts, a.request) {
            (WithdrawalAmounts::Everything, WithdrawalRequest::Everything) => {}
            (WithdrawalAmounts::Named, WithdrawalRequest::Named { fund, escrow }) => {
                if fund == 0 && escrow == 0 {
                    return Err(Error::NothingRequested);
                }
            }
            _ => return Err(Error::WithdrawalForm),
        }
        if self.params.request_refused_with_claims && deposit.claims > 0 {
            return Err(Error::ClaimsOutstanding);
        }
        if deposit.pending.is_some() && self.params.second_request == SecondRequest::Refused {
            return Err(Error::WithdrawalPending);
        }
        // The delay always runs from the slot of this request. A request
        // that replaces another therefore cannot unlock before the one it
        // replaces would have.
        let unlock_slot = self
            .slot
            .checked_add(self.params.withdrawal_delay)
            .ok_or(Error::SlotOverflow)?;

        self.deposit_mut(&a.creator).pending = Some(PendingWithdrawal {
            request: a.request,
            requested_slot: self.slot,
            unlock_slot,
        });
        Ok(unlock_slot)
    }

    /// Removes the pending withdrawal request. Only the owner key can.
    ///
    /// Exists only if `Params::withdrawal_cancel` is set (open point 1).
    pub fn cancel_withdrawal(
        &mut self,
        signers: &Signers,
        a: &CancelWithdrawal,
    ) -> Result<(), Error> {
        if !self.params.withdrawal_cancel {
            return Err(Error::InstructionNotAdopted);
        }
        let deposit = *self.named_deposit(&a.creator, &a.deposit)?;
        if !signers.contains(&deposit.owner) {
            return Err(Error::MissingOwnerSignature);
        }
        if deposit.pending.is_none() {
            return Err(Error::NoWithdrawalPending);
        }
        self.deposit_mut(&a.creator).pending = None;
        Ok(())
    }

    /// Completes the pending withdrawal: at or after its unlock slot, with
    /// no claim outstanding, signed by the owner key. Returns the amounts
    /// moved from the fund and from the escrow.
    ///
    /// Two things here the whitepaper does not settle. The destination is
    /// named at completion and may be any token account of the deposit's
    /// mint other than the deposit's own two. And where a request named
    /// amounts, an account that by now holds less gives up what it holds.
    pub fn complete_withdrawal(
        &mut self,
        signers: &Signers,
        a: &CompleteWithdrawal,
    ) -> Result<(u64, u64), Error> {
        let deposit = *self.named_deposit(&a.creator, &a.deposit)?;
        if !signers.contains(&deposit.owner) {
            return Err(Error::MissingOwnerSignature);
        }
        self.check_token_program(&deposit, &a.token_program)?;
        if a.fund != deposit.fund {
            return Err(Error::FundAddress);
        }
        if a.escrow != deposit.escrow {
            return Err(Error::EscrowAddress);
        }
        let pending = deposit.pending.ok_or(Error::NoWithdrawalPending)?;
        if self.slot < pending.unlock_slot {
            return Err(Error::WithdrawalLocked);
        }
        if deposit.claims > 0 {
            return Err(Error::ClaimsOutstanding);
        }
        if a.destination == deposit.fund || a.destination == deposit.escrow {
            return Err(Error::DestinationIsDepositAccount);
        }
        let destination = self
            .tokens
            .get(&a.destination)
            .ok_or(Error::DestinationNotFound)?;
        if destination.mint != deposit.mint {
            return Err(Error::DestinationMint);
        }
        let fund_held = self.balance(&deposit.fund);
        let escrow_held = self.balance(&deposit.escrow);
        let (fund_amount, escrow_amount) = match pending.request {
            WithdrawalRequest::Everything => (fund_held, escrow_held),
            WithdrawalRequest::Named { fund, escrow } => {
                (fund.min(fund_held), escrow.min(escrow_held))
            }
        };

        self.move_tokens(&deposit.fund, &a.destination, fund_amount, Flow::Withdrawal);
        self.move_tokens(
            &deposit.escrow,
            &a.destination,
            escrow_amount,
            Flow::Withdrawal,
        );
        self.deposit_mut(&a.creator).pending = None;
        Ok((fund_amount, escrow_amount))
    }

    // ---------------------------------------------------------------
    // Redemption (PGM-4 to PGM-9, PGM-13, PGM-18).
    // ---------------------------------------------------------------

    /// Redeems a winning ticket (Appendix D.6).
    ///
    /// `consulted` is the instruction the program finds where the rules
    /// say this instruction's signature check is: the preceding one, or
    /// the one at the index the instruction names. [`Ledger::execute`]
    /// supplies it from the transaction. It is `None` if there is no
    /// instruction there.
    ///
    /// The checks run in this order, and the first to fail is reported:
    /// the recipient's signature; the accounts named; the form of the
    /// signature-check reference; the signature check itself, against the
    /// ticket hash computed here; expiry; the receipt; the win test; the
    /// redeemer's lamports for the receipt. Nothing is changed until all
    /// have passed.
    pub fn redeem(
        &mut self,
        signers: &Signers,
        consulted: Option<&TxInstruction>,
        a: &Redeem,
    ) -> Result<Redeemed, Error> {
        if !signers.contains(&a.recipient) {
            return Err(Error::MissingRecipientSignature);
        }
        let deposit = *self.named_deposit(&a.creator, &a.deposit)?;
        self.check_token_program(&deposit, &a.token_program)?;
        if a.fund != deposit.fund {
            return Err(Error::FundAddress);
        }
        if a.escrow != deposit.escrow {
            return Err(Error::EscrowAddress);
        }
        // Paying the fund to itself would move nothing and count as paid.
        // Paying into the escrow would be burned in the same instruction
        // when the fund falls short. Neither is a payment to a recipient.
        if a.payout_account == deposit.fund || a.payout_account == deposit.escrow {
            return Err(Error::PayoutAccountIsDepositAccount);
        }
        let payout_account = self
            .tokens
            .get(&a.payout_account)
            .ok_or(Error::PayoutAccountNotFound)?;
        if payout_account.mint != deposit.mint {
            return Err(Error::PayoutAccountMint);
        }
        if self.params.payout_destination == PayoutDestination::RecipientOwned
            && (payout_account.holder != Holder::Wallet || payout_account.owner != a.recipient)
        {
            return Err(Error::PayoutAccountOwner);
        }

        // Step 1: the hash, from the supplied fields, this program's own
        // address, and the recipient that signed.
        let ticket_hash = a.ticket_hash(&self.program_id);
        if a.receipt != receipt_address(&self.program_id, &ticket_hash) {
            return Err(Error::ReceiptAddress);
        }

        // Step 2: the checks.
        let reference_ok = match self.params.signature_check_location {
            SignatureCheckLocation::Preceding => a.signature_check_index.is_none(),
            SignatureCheckLocation::NamedIndex => a.signature_check_index.is_some(),
        };
        if !reference_ok {
            return Err(Error::SignatureCheckIndex);
        }
        inspect_signature_check(consulted, &a.creator, &ticket_hash)?;
        if self.slot > a.expiry {
            return Err(Error::Expired);
        }
        if self.receipts.contains_key(&ticket_hash) {
            return Err(Error::AlreadyRedeemed);
        }
        if !wins::<Sha2>(&ticket_hash, &a.rand, a.win_prob) {
            return Err(Error::NotAWinner);
        }
        let rent = self.params.receipt_rent;
        if self.lamports(&a.recipient) < rent {
            return Err(Error::InsufficientLamports);
        }

        // Step 4: the payout. Step 5: what the fund can pay of it.
        let payout = self.payout(a.face_value, a.decay_start);
        let fund_held = self.balance(&deposit.fund);
        let slashed = fund_held < payout;
        let paid = payout.min(fund_held);
        let owed = payout - paid;
        // A total of claims that would not fit is refused, so that the
        // deposit's total always equals the sum over its receipts.
        let claims = deposit
            .claims
            .checked_add(owed)
            .ok_or(Error::ClaimsOverflow)?;

        // Step 3: the receipt.
        *self.lamports.entry(a.recipient).or_insert(0) -= rent;
        self.receipts.insert(
            ticket_hash,
            Receipt {
                address: a.receipt,
                creator: a.creator,
                expiry: a.expiry,
                payout_account: a.payout_account,
                owed,
                payer: a.recipient,
                rent,
            },
        );
        // Step 5: settle.
        self.move_tokens(&deposit.fund, &a.payout_account, paid, Flow::Redemption);
        let burned = if slashed {
            self.burn_escrow(&deposit)
        } else {
            0
        };
        self.deposit_mut(&a.creator).claims = claims;

        let history = self
            .audit
            .tickets
            .entry(ticket_hash)
            .or_insert(TicketHistory {
                creator: a.creator,
                face_value: a.face_value,
                payout,
                paid_at_redemption: 0,
                paid_by_settlement: 0,
                redemptions: 0,
            });
        history.redemptions += 1;
        history.paid_at_redemption = history.paid_at_redemption.saturating_add(paid);

        Ok(Redeemed {
            ticket_hash,
            payout,
            paid,
            owed,
            slashed,
            burned,
        })
    }

    // ---------------------------------------------------------------
    // Claims and receipts (PGM-9, PGM-16, PGM-17).
    // ---------------------------------------------------------------

    /// Pays toward a claim: moves tokens from the ticket fund to the token
    /// account recorded in the receipt, up to the amount owed. Anyone may
    /// submit it, so it takes no signers. Returns what was paid and what
    /// is still owed.
    ///
    /// The instruction carries no amount. It pays the lesser of what is
    /// owed and what the fund holds, and fails if that is zero.
    pub fn settle_claim(&mut self, a: &SettleClaim) -> Result<(u64, u64), Error> {
        let receipt = *self
            .receipts
            .get(&a.ticket_hash)
            .ok_or(Error::ReceiptNotFound)?;
        if a.receipt != receipt.address {
            return Err(Error::ReceiptAddress);
        }
        if a.creator != receipt.creator {
            return Err(Error::ReceiptDeposit);
        }
        if receipt.owed == 0 {
            return Err(Error::NothingOwed);
        }
        let deposit = *self.named_deposit(&a.creator, &a.deposit)?;
        self.check_token_program(&deposit, &a.token_program)?;
        if a.fund != deposit.fund {
            return Err(Error::FundAddress);
        }
        if a.payout_account != receipt.payout_account {
            return Err(Error::PayoutAccountMismatch);
        }
        let paid = receipt.owed.min(self.balance(&deposit.fund));
        if paid == 0 {
            return Err(Error::FundEmpty);
        }

        self.move_tokens(
            &deposit.fund,
            &receipt.payout_account,
            paid,
            Flow::Settlement,
        );
        let still_owed = receipt.owed - paid;
        if let Some(receipt) = self.receipts.get_mut(&a.ticket_hash) {
            receipt.owed = still_owed;
        }
        let deposit = self.deposit_mut(&a.creator);
        deposit.claims = deposit.claims.saturating_sub(paid);
        if let Some(history) = self.audit.tickets.get_mut(&a.ticket_hash) {
            history.paid_by_settlement = history.paid_by_settlement.saturating_add(paid);
        }
        Ok((paid, still_owed))
    }

    /// Closes a receipt after the ticket's expiry, once nothing is owed on
    /// it, and returns its storage deposit to the account that paid it.
    /// Returns the lamports returned.
    ///
    /// A ticket cannot be redeemed after its expiry, and its receipt
    /// cannot be closed until then, so closing a receipt never reopens the
    /// ticket.
    pub fn close_receipt(&mut self, signers: &Signers, a: &CloseReceipt) -> Result<u64, Error> {
        let receipt = *self
            .receipts
            .get(&a.ticket_hash)
            .ok_or(Error::ReceiptNotFound)?;
        if a.receipt != receipt.address {
            return Err(Error::ReceiptAddress);
        }
        if self.slot <= receipt.expiry {
            return Err(Error::ReceiptNotExpired);
        }
        if receipt.owed > 0 {
            return Err(Error::ReceiptOwed);
        }
        if a.rent_to != receipt.payer {
            return Err(Error::RentDestination);
        }
        if self.params.receipt_closer == ReceiptCloser::PayerOnly
            && !signers.contains(&receipt.payer)
        {
            return Err(Error::MissingPayerSignature);
        }

        self.receipts.remove(&a.ticket_hash);
        self.pay_lamports(receipt.payer, receipt.rent);
        Ok(receipt.rent)
    }

    // ---------------------------------------------------------------
    // Internals.
    // ---------------------------------------------------------------

    /// The deposit of `creator`, provided `address` is where its record
    /// belongs.
    fn named_deposit(&self, creator: &Key, address: &Key) -> Result<&Deposit, Error> {
        if *address != deposit_address(&self.program_id, creator) {
            return Err(Error::DepositAddress);
        }
        self.deposits.get(creator).ok_or(Error::DepositNotFound)
    }

    fn deposit_mut(&mut self, creator: &Key) -> &mut Deposit {
        self.deposits
            .get_mut(creator)
            .expect("the caller has already found this deposit")
    }

    fn check_token_program(&self, deposit: &Deposit, named: &Key) -> Result<(), Error> {
        match self.mints.get(&deposit.mint) {
            Some(mint) if mint.token_program == *named => Ok(()),
            _ => Err(Error::TokenProgram),
        }
    }

    fn pay_lamports(&mut self, to: Key, amount: u64) {
        let balance = self.lamports.entry(to).or_insert(0);
        *balance = balance.saturating_add(amount);
    }

    fn totals(&mut self, deposit: Key) -> &mut DepositTotals {
        self.audit.deposits.entry(deposit).or_default()
    }

    fn credit(&mut self, to: &Key, amount: u64) {
        let Some(account) = self.tokens.get_mut(to) else {
            return;
        };
        account.balance = account.balance.saturating_add(amount);
        match account.holder {
            Holder::Wallet => {}
            Holder::Fund(deposit) => self.totals(deposit).fund_in += u128::from(amount),
            Holder::Escrow(deposit) => self.totals(deposit).escrow_in += u128::from(amount),
        }
    }

    /// Moves tokens. The caller has checked that both accounts exist, are
    /// of one mint, and that `from` holds the amount.
    fn move_tokens(&mut self, from: &Key, to: &Key, amount: u64, flow: Flow) {
        let Some(source) = self.tokens.get_mut(from) else {
            return;
        };
        source.balance -= amount;
        let amount_wide = u128::from(amount);
        match (source.holder, flow) {
            (Holder::Wallet, _) => {}
            (Holder::Fund(d), Flow::Redemption) => {
                self.totals(d).paid_at_redemption += amount_wide;
            }
            (Holder::Fund(d), Flow::Settlement) => {
                self.totals(d).paid_by_settlement += amount_wide;
            }
            (Holder::Fund(d), Flow::Withdrawal) => self.totals(d).fund_withdrawn += amount_wide,
            (Holder::Escrow(d), Flow::Withdrawal) => {
                self.totals(d).escrow_withdrawn += amount_wide;
            }
            (Holder::Fund(d), Flow::Transfer) | (Holder::Escrow(d), _) => {
                self.totals(d).irregular += amount_wide;
            }
        }
        self.credit(to, amount);
    }

    /// Burns everything the deposit's escrow holds and returns the amount.
    fn burn_escrow(&mut self, deposit: &Deposit) -> u64 {
        let Some(escrow) = self.tokens.get_mut(&deposit.escrow) else {
            return 0;
        };
        let amount = escrow.balance;
        escrow.balance = 0;
        if let Some(mint) = self.mints.get_mut(&deposit.mint) {
            mint.burned = mint.burned.saturating_add(amount);
        }
        self.totals(deposit.address).burned += u128::from(amount);
        amount
    }
}

/// Decides whether `consulted` is proof that the built-in Ed25519 program
/// verified a signature of `ticket_hash` under `creator`.
///
/// Only one form is accepted: an instruction addressed to the built-in
/// program that checks exactly one signature, reads the signature, the
/// key, and the message from its own data, and whose key and message are
/// exactly the creator key and the ticket hash. Anything else is refused,
/// including forms the built-in program would accept and verify
/// correctly, such as an instruction that names its own index outright or
/// one that checks several signatures of which one is the right one. The
/// program gains nothing by accepting them and each is one more shape to
/// get wrong.
pub fn inspect_signature_check(
    consulted: Option<&TxInstruction>,
    creator: &Key,
    ticket_hash: &Digest,
) -> Result<(), Error> {
    let check: &SignatureCheck = match consulted {
        Some(TxInstruction::SignatureCheck(check)) => check,
        _ => return Err(Error::SignatureCheckMissing),
    };
    if check.program_id != ED25519_PROGRAM {
        return Err(Error::SignatureCheckProgram);
    }
    if check.signature_count != 1 {
        return Err(Error::SignatureCheckCount);
    }
    if !check.is_self_contained() {
        return Err(Error::SignatureCheckIndirect);
    }
    if check.public_key != *creator {
        return Err(Error::SignatureCheckKey);
    }
    if check.message.as_slice() != ticket_hash.as_slice() {
        return Err(Error::SignatureCheckMessage);
    }
    Ok(())
}
