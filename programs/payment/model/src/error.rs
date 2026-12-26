//! Why an instruction was refused.

/// The rule an instruction failed. Each variant names one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    // Signatures.
    /// The creator key did not sign a transaction that opens a deposit.
    MissingCreatorSignature,
    /// The owner key did not sign a transaction that opens, withdraws from,
    /// or closes a deposit.
    MissingOwnerSignature,
    /// The ticket's recipient did not sign the redeeming transaction.
    MissingRecipientSignature,
    /// The account named to pay a storage deposit, or to recover one, did
    /// not sign.
    MissingPayerSignature,

    // Accounts.
    /// The token program named is not an accepted one, or is not the one
    /// the deposit's mint belongs to.
    TokenProgram,
    /// The mint does not exist.
    MintNotFound,
    /// The mint is one the program does not accept.
    MintNotAllowed,
    /// The deposit record named is not at the address derived from the
    /// creator key.
    DepositAddress,
    /// The ticket fund named is not the deposit's.
    FundAddress,
    /// The penalty escrow named is not the deposit's.
    EscrowAddress,
    /// The receipt named is not at the address derived from the ticket
    /// hash.
    ReceiptAddress,
    /// A deposit already exists for this creator key.
    DepositExists,
    /// No deposit exists for this creator key.
    DepositNotFound,
    /// The payer cannot cover the storage deposit.
    InsufficientLamports,
    /// A storage deposit can go only to the account the rules name: a
    /// receipt's to its payer, a closed deposit's to its owner.
    RentDestination,

    // Withdrawal and closing.
    /// The instruction is not part of the program under the parameters in
    /// force.
    InstructionNotAdopted,
    /// The request names amounts where the rules take everything, or the
    /// reverse.
    WithdrawalForm,
    /// The request names zero for both accounts.
    NothingRequested,
    /// A withdrawal is already pending and a second request is refused.
    WithdrawalPending,
    /// No withdrawal is pending.
    NoWithdrawalPending,
    /// The pending withdrawal has not reached its unlock slot.
    WithdrawalLocked,
    /// The deposit has outstanding claims.
    ClaimsOutstanding,
    /// The unlock slot would not fit in 64 bits.
    SlotOverflow,
    /// The destination token account does not exist.
    DestinationNotFound,
    /// The destination token account is of another mint.
    DestinationMint,
    /// The destination is the deposit's own fund or escrow.
    DestinationIsDepositAccount,
    /// The deposit still holds tokens or has a withdrawal pending.
    DepositNotEmpty,

    // Redemption.
    /// The token account to be paid does not exist.
    PayoutAccountNotFound,
    /// The token account to be paid is of another mint.
    PayoutAccountMint,
    /// The token account to be paid is not the recipient's own, where the
    /// rules require that.
    PayoutAccountOwner,
    /// The token account to be paid is the deposit's own fund or escrow.
    PayoutAccountIsDepositAccount,
    /// The instruction names a signature-check index where the rules use
    /// the preceding instruction, or names none where the rules need one.
    SignatureCheckIndex,
    /// There is no instruction where the signature check should be, or it
    /// is not a signature check.
    SignatureCheckMissing,
    /// The instruction found there is not addressed to the built-in
    /// Ed25519 program.
    SignatureCheckProgram,
    /// The Ed25519 instruction does not check exactly one signature.
    SignatureCheckCount,
    /// The Ed25519 instruction takes its signature, key, or message from
    /// another instruction's data.
    SignatureCheckIndirect,
    /// The key the Ed25519 instruction checked is not the creator key.
    SignatureCheckKey,
    /// The message the Ed25519 instruction checked is not the ticket hash.
    SignatureCheckMessage,
    /// The current slot is past the ticket's expiry.
    Expired,
    /// A receipt exists for the ticket hash.
    AlreadyRedeemed,
    /// The ticket does not win.
    NotAWinner,
    /// The deposit's total of outstanding claims would not fit in 64 bits.
    ClaimsOverflow,

    // Claims and receipts.
    /// No receipt exists for the ticket hash.
    ReceiptNotFound,
    /// The receipt is for a ticket drawn on another deposit.
    ReceiptDeposit,
    /// The token account named is not the one recorded in the receipt.
    PayoutAccountMismatch,
    /// Nothing is owed on the receipt.
    NothingOwed,
    /// The ticket fund is empty, so there is nothing to settle with.
    FundEmpty,
    /// The ticket named in the receipt has not yet expired.
    ReceiptNotExpired,
    /// An amount is still owed on the receipt.
    ReceiptOwed,

    // The transaction around the program.
    /// The transaction ran out of compute.
    ComputeExhausted,
    /// The built-in Ed25519 program found a signature invalid.
    Ed25519Rejected,

    // Ordinary token transfers, which are not program instructions.
    /// The token account does not exist.
    TokenAccountNotFound,
    /// The two token accounts are of different mints.
    TokenMintMismatch,
    /// The source account's owner did not sign.
    MissingTokenOwnerSignature,
    /// The source account is controlled by the program. No signature can
    /// move tokens out of it.
    ProgramControlledAccount,
    /// The source account holds less than the amount.
    InsufficientTokens,
}

/// A failed transaction: which instruction failed and why. Nothing the
/// transaction did before that point remains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxError {
    /// Index of the failing instruction within the transaction.
    pub index: usize,
    /// The rule it failed.
    pub error: Error,
}
