//! The rules that are not yet decided, as named parameters.
//!
//! Section 3 of the build plan lists points the whitepaper leaves open. The
//! model does not decide them. Each one the model needs is a field of
//! [`Params`], and [`Params::default`] gives every field a provisional
//! value so that the model can run. None of the defaults is a decision.
//! P-0.1 makes the decisions, and the fields that survive become constants
//! of the program.
//!
//! Three fields at the end are not open points. They stand in for facts of
//! the platform that the real program reads from Solana and the model has
//! to be told.

/// Whether a withdrawal request names amounts (open point 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithdrawalAmounts {
    /// A request names an amount for the ticket fund and one for the
    /// penalty escrow. Completion moves each amount, or the whole balance
    /// if the account by then holds less.
    Named,
    /// A request names no amount. Completion moves whatever both accounts
    /// hold at that time.
    Everything,
}

/// What a second withdrawal request does while one is pending (open
/// point 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondRequest {
    /// It is refused. The owner must cancel, if canceling exists, or
    /// complete the first.
    Refused,
    /// It replaces the first, and the delay starts again from the slot of
    /// the second request. A replacement can therefore never unlock sooner
    /// than the request it replaces.
    ReplacesAndRestarts,
}

/// What a ticket pays after many halvings (open point 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecayFloor {
    /// Halving continues until the payout is zero, as
    /// [`fsp_wire::ticket::payout_at`] computes it.
    Zero,
    /// Halving stops after this many intervals. An unexpired ticket never
    /// pays less than its face value shifted right this many places.
    AfterHalvings(u32),
}

/// Which token account a redemption may pay (open point 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutDestination {
    /// Only a token account owned by the signing recipient.
    RecipientOwned,
    /// Any token account of the deposit's mint that the signing recipient
    /// names, other than the deposit's own fund and escrow.
    AnyOfMint,
}

/// Where a redeem instruction looks for its signature check (open point 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureCheckLocation {
    /// The instruction immediately before the redeem instruction, as
    /// Appendix D.6 is written.
    Preceding,
    /// The instruction whose index the redeem instruction names.
    NamedIndex,
}

/// Which token programs a deposit's mint may belong to (open point 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenPrograms {
    /// The original token program only.
    OriginalOnly,
    /// The original program and the newer one. The model has no notion of
    /// the newer program's optional features (transfer fees, transfer
    /// hooks), so this setting only widens which program address is
    /// accepted. It says nothing about whether those features are safe.
    OriginalAndNewer,
}

/// Who may close a receipt (open point 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptCloser {
    /// Only the account that paid the receipt's storage deposit, which
    /// must sign.
    PayerOnly,
    /// Anyone. The storage deposit still goes to the account that paid it.
    Anyone,
}

/// The undecided rules and the platform facts the model runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Slots between a withdrawal request and the first slot at which it
    /// can be completed. Open point 1, "the length of the delay".
    pub withdrawal_delay: u64,
    /// Open point 1, "whether a request names amounts or takes everything".
    pub withdrawal_amounts: WithdrawalAmounts,
    /// Whether a cancel instruction exists. Open point 1, "whether it can
    /// be canceled".
    pub withdrawal_cancel: bool,
    /// Open point 1, "whether a second request replaces the first".
    pub second_request: SecondRequest,
    /// Whether a withdrawal request, and not only its completion, is
    /// refused while the deposit has outstanding claims. Appendix D.7
    /// refuses completion and says nothing of the request. This is not one
    /// of the plan's nine points. It is a field because the model cannot
    /// avoid the question.
    pub request_refused_with_claims: bool,
    /// Slots per halving of a ticket's payout after its decay start. Zero
    /// means no decay. Open point 2, "the decay interval".
    pub decay_interval: u64,
    /// Open point 2, "whether a ticket past its last halving pays zero or
    /// a floor".
    pub decay_floor: DecayFloor,
    /// Open point 3, "where the payout goes".
    pub payout_destination: PayoutDestination,
    /// Open point 4, how a redeem instruction finds its signature check.
    pub signature_check_location: SignatureCheckLocation,
    /// Open point 5, "which token programs".
    pub token_programs: TokenPrograms,
    /// Whether a deposit may be opened for wrapped SOL. Open point 6. The
    /// model burns every token alike. If this is `true` the model does not
    /// reflect the fact that wrapped SOL cannot be burned that way.
    pub wrapped_sol_allowed: bool,
    /// Whether an empty deposit can be closed. The owner key closes it and
    /// receives its storage deposit, as Appendix D.7 and Section 6 of the
    /// plan word it. Open point 7.
    pub deposit_close: bool,
    /// Open point 8, "who may close" a receipt.
    pub receipt_closer: ReceiptCloser,

    /// Platform stand-in: the storage deposit, in lamports, of a deposit
    /// record with its two token accounts.
    pub deposit_rent: u64,
    /// Platform stand-in: the storage deposit, in lamports, of a receipt.
    pub receipt_rent: u64,
    /// Platform stand-in: what one instruction to the payment program is
    /// charged against a transaction's compute limit. The model cannot
    /// measure compute. This exists so that a transaction can be made to
    /// run out partway and the all-or-nothing rule can be tested.
    pub compute_units_per_instruction: u64,
}

impl Default for Params {
    /// Provisional values for every field. None is a decision.
    fn default() -> Self {
        Self {
            // Provisional: about one day at 400 ms per slot.
            withdrawal_delay: 216_000,
            // Provisional.
            withdrawal_amounts: WithdrawalAmounts::Named,
            // Provisional: canceling leaves the tokens where sellers
            // expect them, so it is offered.
            withdrawal_cancel: true,
            // Provisional: the narrower rule.
            second_request: SecondRequest::Refused,
            // Provisional: Appendix D.7 as written, which refuses only
            // the completion.
            request_refused_with_claims: false,
            // Provisional: about one hour at 400 ms per slot.
            decay_interval: 9_000,
            // Provisional: what `fsp-wire` already computes.
            decay_floor: DecayFloor::Zero,
            // Provisional: the narrower rule.
            payout_destination: PayoutDestination::RecipientOwned,
            // Provisional: Appendix D.6 as written.
            signature_check_location: SignatureCheckLocation::Preceding,
            // Provisional: the plan's recommendation.
            token_programs: TokenPrograms::OriginalOnly,
            // Provisional: excluded, since no other way to destroy a
            // slashed escrow has been defined.
            wrapped_sol_allowed: false,
            // Provisional: not adopted until decided.
            deposit_close: false,
            // Provisional: the narrower rule.
            receipt_closer: ReceiptCloser::PayerOnly,
            deposit_rent: 6_000_000,
            receipt_rent: 1_500_000,
            compute_units_per_instruction: 1,
        }
    }
}
