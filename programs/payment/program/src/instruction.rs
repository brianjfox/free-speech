//! Instruction encodings and error codes.
//!
//! These are provisional and local to this crate. The build plan (P-0.5)
//! has them move to `fsp-wire`, where the server and clients compile the
//! same definitions.

use fsp_wire::hash::Sha256;
use fsp_wire::ticket::{Ticket, commitment};
use pinocchio::error::ProgramError;

/// Tag of the instruction that opens a deposit: a record, an empty ticket
/// fund, and an empty penalty escrow. No arguments.
///
/// Accounts: the payer (signer, writable), the creator key (signer), the
/// owner key (signer), the deposit record (writable), the ticket fund
/// (writable), the penalty escrow (writable), the mint, the system
/// program, the token program.
pub const OPEN_DEPOSIT: u8 = 0x01;

/// Tag of the instruction that records a withdrawal request. Arguments:
/// the amount asked from the ticket fund, then from the penalty escrow,
/// each a `u64`.
///
/// Accounts: the owner key (signer), the deposit record (writable).
pub const REQUEST_WITHDRAWAL: u8 = 0x02;

/// Tag of the instruction that cancels the pending withdrawal request. No
/// arguments.
///
/// Accounts: the owner key (signer), the deposit record (writable).
pub const CANCEL_WITHDRAWAL: u8 = 0x03;

/// Tag of the instruction that completes the pending withdrawal once its
/// delay has passed. No arguments.
///
/// Accounts: the owner key (signer), the deposit record (writable), the
/// ticket fund (writable), the penalty escrow (writable), the token
/// account to be paid (writable), the token program.
pub const COMPLETE_WITHDRAWAL: u8 = 0x04;

/// Tag of the instruction that redeems a winning ticket. Arguments: those
/// of [`VerifyTicket`].
///
/// Accounts: the recipient (signer, writable), the deposit record
/// (writable), the ticket fund (writable), the penalty escrow (writable),
/// the mint (writable), the receipt (writable), the token account to be
/// paid (writable), the instructions sysvar, the system program, the
/// token program. The instruction before this one in the transaction
/// must be the creator's signature check.
pub const REDEEM: u8 = 0x05;

/// Tag of the instruction that pays toward a claim from the ticket fund.
/// No arguments, and no signature: anyone may settle a debt.
///
/// Accounts: the receipt (writable), the deposit record (writable), the
/// ticket fund (writable), the token account the receipt names
/// (writable), the token program.
pub const SETTLE_CLAIM: u8 = 0x06;

/// Tag of the instruction that closes a receipt after its ticket's
/// expiry, once nothing is owed on it, and returns its storage deposit.
/// No arguments.
///
/// Accounts: the recipient who paid for the receipt (signer, writable),
/// the receipt (writable).
pub const CLOSE_RECEIPT: u8 = 0x07;

/// Tag of the trial instruction that verifies a ticket and changes
/// nothing.
///
/// Accounts: the recipient (signer), then the instructions sysvar. The
/// instruction before this one in the transaction must be the creator's
/// signature check, in the one form [`crate::sigcheck::inspect`] accepts.
pub const VERIFY_TICKET: u8 = 0xF0;

/// Why the program refused an instruction, as the custom error code a
/// client sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PaymentError {
    /// No instruction precedes this one, so nothing can have checked the
    /// creator's signature.
    NoSignatureCheck = 1,
    /// The preceding instruction is not addressed to the built-in Ed25519
    /// program.
    NotEd25519Program = 2,
    /// The preceding instruction is not in the one accepted form: one
    /// signature, with the key, signature, and message all in its own
    /// data at the fixed places.
    SignatureCheckForm = 3,
    /// The key that was checked is not the ticket's creator.
    WrongSigner = 4,
    /// The message that was checked is not the ticket's hash.
    WrongMessage = 5,
    /// The ticket did not win.
    NotAWinner = 6,
    /// The ticket has expired.
    Expired = 7,
    /// The deposit record is not at the address derived from the creator
    /// key.
    DepositAddress = 8,
    /// The ticket fund is not the deposit's.
    FundAddress = 9,
    /// The penalty escrow is not the deposit's.
    EscrowAddress = 10,
    /// A deposit, or one of its accounts, already exists there.
    DepositExists = 11,
    /// The mint is not one a deposit may hold.
    MintNotAllowed = 12,
    /// The token program is not the accepted one, or the mint is not its.
    TokenProgram = 13,
    /// The account is not a deposit record of this program.
    NotADeposit = 14,
    /// The creator key did not sign.
    MissingCreatorSignature = 15,
    /// The deposit's owner key did not sign.
    MissingOwnerSignature = 16,
    /// The payer did not sign.
    MissingPayerSignature = 17,
    /// A withdrawal request names nothing.
    NothingRequested = 18,
    /// A withdrawal request is already pending.
    WithdrawalPending = 19,
    /// No withdrawal request is pending.
    NoWithdrawalPending = 20,
    /// The withdrawal delay has not passed.
    WithdrawalLocked = 21,
    /// Claims are outstanding against the deposit.
    ClaimsOutstanding = 22,
    /// A withdrawal may not be paid into the deposit's own accounts.
    DestinationIsDepositAccount = 23,
    /// The unlock slot cannot be represented.
    SlotOverflow = 24,
    /// The system program account is not the system program.
    SystemProgram = 25,
    /// The recipient did not sign.
    MissingRecipientSignature = 26,
    /// A ticket may not be paid into the deposit's own accounts.
    PayoutAccountIsDepositAccount = 27,
    /// The account to be paid is not a token account of the recipient.
    PayoutAccountOwner = 28,
    /// The account to be paid holds another token.
    PayoutAccountMint = 29,
    /// The receipt is not at the address derived from the ticket's hash.
    ReceiptAddress = 30,
    /// The ticket has been redeemed already.
    AlreadyRedeemed = 31,
    /// The deposit's total of claims cannot be represented.
    ClaimsOverflow = 32,
    /// The account is not a receipt of this program.
    NotAReceipt = 33,
    /// The receipt's claim is against another deposit.
    ReceiptDeposit = 34,
    /// Nothing is owed on the receipt.
    NothingOwed = 35,
    /// The account to be paid is not the one the receipt names.
    PayoutAccountMismatch = 36,
    /// The ticket fund holds nothing to pay a claim with.
    FundEmpty = 37,
    /// The ticket has not yet expired, so its receipt must stay.
    ReceiptNotExpired = 38,
    /// A claim is still owed on the receipt.
    ReceiptOwed = 39,
    /// The mint is not the deposit's.
    MintAddress = 40,
    /// The ticket's creator is not the deposit's.
    WrongDeposit = 41,
}

impl From<PaymentError> for ProgramError {
    fn from(e: PaymentError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

/// The arguments of [`VERIFY_TICKET`]: the fields of Appendix D.6, less
/// the recipient, which is the signer, and the hash, which the program
/// computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyTicket {
    /// The ticket's creator key.
    pub creator: [u8; 32],
    /// The recipient's random value.
    pub rand: [u8; 32],
    /// The ticket's nonce.
    pub nonce: [u8; 32],
    /// The ticket's face value.
    pub face_value: u64,
    /// The ticket's win threshold.
    pub win_prob: u64,
    /// The ticket's decay start slot.
    pub decay_start: u64,
    /// The ticket's expiry slot.
    pub expiry: u64,
}

impl VerifyTicket {
    /// Length of the encoding, without the tag.
    pub const LEN: usize = 32 * 3 + 8 * 4;

    /// Encodes the arguments for the trial instruction, with its tag in
    /// front.
    pub fn encode(&self) -> [u8; Self::LEN + 1] {
        self.encode_as(VERIFY_TICKET)
    }

    /// Encodes the arguments with the given tag in front.
    pub fn encode_as(&self, tag: u8) -> [u8; Self::LEN + 1] {
        let mut out = [0u8; Self::LEN + 1];
        out[0] = tag;
        out[1..33].copy_from_slice(&self.creator);
        out[33..65].copy_from_slice(&self.rand);
        out[65..97].copy_from_slice(&self.nonce);
        out[97..105].copy_from_slice(&self.face_value.to_le_bytes());
        out[105..113].copy_from_slice(&self.win_prob.to_le_bytes());
        out[113..121].copy_from_slice(&self.decay_start.to_le_bytes());
        out[121..129].copy_from_slice(&self.expiry.to_le_bytes());
        out
    }

    /// Decodes the arguments from what follows the tag. The length must
    /// be exact.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let data: &[u8; Self::LEN] = data.try_into().ok()?;
        let key = |at: usize| -> [u8; 32] {
            let mut k = [0u8; 32];
            k.copy_from_slice(&data[at..at + 32]);
            k
        };
        let int = |at: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[at..at + 8]);
            u64::from_le_bytes(b)
        };
        Some(Self {
            creator: key(0),
            rand: key(32),
            nonce: key(64),
            face_value: int(96),
            win_prob: int(104),
            decay_start: int(112),
            expiry: int(120),
        })
    }

    /// The ticket these arguments describe, for the program at `program`
    /// and the recipient who signed. The signature field is left empty:
    /// it is not part of the hash.
    pub fn ticket<H: Sha256>(&self, program: &[u8; 32], recipient: &[u8; 32]) -> Ticket {
        Ticket {
            program: *program,
            creator: self.creator,
            recipient: *recipient,
            rand_hash: commitment::<H>(&self.rand),
            nonce: self.nonce,
            face_value: self.face_value,
            win_prob: self.win_prob,
            decay_start: self.decay_start,
            expiry: self.expiry,
            creator_sig: [0; 64],
        }
    }
}
