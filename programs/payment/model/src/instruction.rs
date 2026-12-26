//! Instructions, transactions, and the addresses they name.
//!
//! The byte encodings of instructions and the seeds of program-derived
//! addresses belong to `fsp-wire` and are fixed by P-0.5. The model needs
//! only their meaning: which fields an instruction carries and which
//! accounts it names. Addresses here are derived by hashing, which has the
//! one property the model relies on: each address is determined by the
//! program and the thing it is derived from, and by nothing else.

use std::collections::BTreeSet;

use fsp_wire::hash::{Digest, Sha2, Sha256};
use fsp_wire::ticket::{Ticket, commitment};

/// A public key or an account address.
pub type Key = [u8; 32];

/// The public keys that signed a transaction.
pub type Signers = BTreeSet<Key>;

const fn label(text: &str) -> Key {
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < bytes.len() && i < 32 {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

/// The model's stand-in for the address of the built-in Ed25519 program.
/// It is not the real address.
pub const ED25519_PROGRAM: Key = label("model:ed25519-program");
/// The model's stand-in for the address of the original token program.
pub const TOKEN_PROGRAM: Key = label("model:token-program");
/// The model's stand-in for the address of the newer token program.
pub const NEWER_TOKEN_PROGRAM: Key = label("model:newer-token-program");
/// The model's stand-in for the wrapped SOL mint.
pub const WRAPPED_SOL_MINT: Key = label("model:wrapped-sol-mint");

/// Address of the deposit record of `creator` under `program`.
pub fn deposit_address(program: &Key, creator: &Key) -> Key {
    Sha2::hashv(&[b"model/deposit", program, creator])
}

/// Address of the ticket fund of the deposit record at `deposit`.
pub fn fund_address(program: &Key, deposit: &Key) -> Key {
    Sha2::hashv(&[b"model/fund", program, deposit])
}

/// Address of the penalty escrow of the deposit record at `deposit`.
pub fn escrow_address(program: &Key, deposit: &Key) -> Key {
    Sha2::hashv(&[b"model/escrow", program, deposit])
}

/// Address of the receipt for `ticket_hash` under `program`.
pub fn receipt_address(program: &Key, ticket_hash: &Digest) -> Key {
    Sha2::hashv(&[b"model/receipt", program, ticket_hash])
}

/// Where an Ed25519 instruction says one of its inputs is to be read from.
///
/// The built-in program does not require the signature, the key, and the
/// message to sit in its own instruction data. Each can be read from the
/// data of any instruction in the transaction. A program that confirms a
/// check by reading the Ed25519 instruction's data at the usual positions,
/// without looking at where the instruction said its inputs were, can be
/// shown one key and message while the built-in program verified another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSource {
    /// The Ed25519 instruction's own data, named in the way that means
    /// "this instruction" wherever the instruction sits.
    ThisInstruction,
    /// The data of the instruction at this index. An index that happens to
    /// be the Ed25519 instruction's own is still this variant.
    Instruction(u16),
}

/// A description of an instruction as the redeem instruction sees it when
/// it looks for its signature check.
///
/// This is the model's form of what the real program reads from the
/// transaction. It carries enough structure to express the crafted
/// transactions of Section 6 of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureCheck {
    /// The program the instruction is addressed to. Only
    /// [`ED25519_PROGRAM`] verifies anything.
    pub program_id: Key,
    /// How many signatures the instruction says it checks.
    pub signature_count: u8,
    /// Where the instruction says the signature is.
    pub signature_source: DataSource,
    /// Where the instruction says the public key is.
    pub public_key_source: DataSource,
    /// Where the instruction says the message is.
    pub message_source: DataSource,
    /// The public key found in this instruction's own data. If
    /// `public_key_source` is [`DataSource::ThisInstruction`], this is the
    /// key that was verified. If not, it is only what a careless reader
    /// would take for it.
    pub public_key: Key,
    /// The message found in this instruction's own data, with the same
    /// caution as `public_key`.
    pub message: Vec<u8>,
    /// The signature found in this instruction's own data.
    pub signature: [u8; 64],
}

impl SignatureCheck {
    /// The one form the program accepts: an instruction to the built-in
    /// Ed25519 program that checks a single signature, with the signature,
    /// key, and message all in its own data.
    pub fn canonical(public_key: Key, message: &[u8], signature: [u8; 64]) -> Self {
        Self {
            program_id: ED25519_PROGRAM,
            signature_count: 1,
            signature_source: DataSource::ThisInstruction,
            public_key_source: DataSource::ThisInstruction,
            message_source: DataSource::ThisInstruction,
            public_key,
            message: message.to_vec(),
            signature,
        }
    }

    /// Whether every input is read from the instruction's own data.
    pub fn is_self_contained(&self) -> bool {
        self.signature_source == DataSource::ThisInstruction
            && self.public_key_source == DataSource::ThisInstruction
            && self.message_source == DataSource::ThisInstruction
    }
}

/// One instruction of a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxInstruction {
    /// An instruction in the shape of an Ed25519 signature check. Whether
    /// it is one depends on the program it is addressed to.
    SignatureCheck(SignatureCheck),
    /// An instruction to the payment program.
    Payment(Instruction),
    /// An ordinary token transfer, signed by the owner of `from`. This is
    /// how deposits are funded. It is not a program instruction.
    TokenTransfer {
        /// Source token account.
        from: Key,
        /// Destination token account.
        to: Key,
        /// Amount in base units.
        amount: u64,
    },
    /// An instruction to some other program, of no interest to this one.
    Other {
        /// The program it is addressed to.
        program_id: Key,
    },
}

/// A transaction: all of it takes effect or none of it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// The public keys that signed it.
    pub signers: Signers,
    /// Its instructions, in order.
    pub instructions: Vec<TxInstruction>,
    /// The most compute it may use, in the model's units (see
    /// `Params::compute_units_per_instruction`).
    pub compute_limit: u64,
}

impl Transaction {
    /// A transaction with no compute limit to speak of.
    pub fn new(signers: &[Key], instructions: Vec<TxInstruction>) -> Self {
        Self {
            signers: signers.iter().copied().collect(),
            instructions,
            compute_limit: u64::MAX,
        }
    }
}

/// An instruction to the payment program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Instruction {
    /// Open a deposit.
    OpenDeposit(OpenDeposit),
    /// Close an empty deposit.
    CloseDeposit(CloseDeposit),
    /// Record a withdrawal request.
    RequestWithdrawal(RequestWithdrawal),
    /// Cancel the pending withdrawal request.
    CancelWithdrawal(CancelWithdrawal),
    /// Complete the pending withdrawal.
    CompleteWithdrawal(CompleteWithdrawal),
    /// Redeem a winning ticket.
    Redeem(Redeem),
    /// Pay toward a claim.
    SettleClaim(SettleClaim),
    /// Close a receipt.
    CloseReceipt(CloseReceipt),
}

/// Opens a deposit. Signed by the creator key, the owner key, and the
/// payer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenDeposit {
    /// The ticket key.
    pub creator: Key,
    /// The key that alone can withdraw and close.
    pub owner: Key,
    /// The token the deposit holds.
    pub mint: Key,
    /// The token program the mint belongs to.
    pub token_program: Key,
    /// Who pays the storage deposit.
    pub payer: Key,
    /// The deposit record to create.
    pub deposit: Key,
    /// The ticket fund to create.
    pub fund: Key,
    /// The penalty escrow to create.
    pub escrow: Key,
}

impl OpenDeposit {
    /// The instruction with its three addresses derived correctly, on the
    /// original token program.
    pub fn new(program: &Key, creator: Key, owner: Key, mint: Key, payer: Key) -> Self {
        let deposit = deposit_address(program, &creator);
        Self {
            creator,
            owner,
            mint,
            token_program: TOKEN_PROGRAM,
            payer,
            deposit,
            fund: fund_address(program, &deposit),
            escrow: escrow_address(program, &deposit),
        }
    }
}

/// Closes an empty deposit. Signed by the owner key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseDeposit {
    /// The deposit's creator key.
    pub creator: Key,
    /// The deposit record.
    pub deposit: Key,
    /// Where the storage deposit is to go. Must be the owner key.
    pub rent_to: Key,
}

/// What a withdrawal request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithdrawalRequest {
    /// Everything both accounts hold when the withdrawal is completed.
    Everything,
    /// Up to these amounts.
    Named {
        /// From the ticket fund.
        fund: u64,
        /// From the penalty escrow.
        escrow: u64,
    },
}

/// Records a withdrawal request. Signed by the owner key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestWithdrawal {
    /// The deposit's creator key.
    pub creator: Key,
    /// The deposit record.
    pub deposit: Key,
    /// What is asked for.
    pub request: WithdrawalRequest,
}

/// Cancels the pending withdrawal request. Signed by the owner key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancelWithdrawal {
    /// The deposit's creator key.
    pub creator: Key,
    /// The deposit record.
    pub deposit: Key,
}

/// Completes the pending withdrawal. Signed by the owner key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompleteWithdrawal {
    /// The deposit's creator key.
    pub creator: Key,
    /// The deposit record.
    pub deposit: Key,
    /// The deposit's ticket fund.
    pub fund: Key,
    /// The deposit's penalty escrow.
    pub escrow: Key,
    /// The token account that receives the tokens.
    pub destination: Key,
    /// The token program of the deposit's mint.
    pub token_program: Key,
}

/// Redeems a winning ticket. Signed by the recipient.
///
/// The fields are those of Appendix D.6. The ticket hash is not among
/// them: the program computes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Redeem {
    /// The ticket's creator key.
    pub creator: Key,
    /// The ticket's recipient: the signer who redeems, and who pays the
    /// receipt's storage deposit.
    pub recipient: Key,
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
    /// The creator's deposit record.
    pub deposit: Key,
    /// The deposit's ticket fund.
    pub fund: Key,
    /// The deposit's penalty escrow.
    pub escrow: Key,
    /// The receipt to create.
    pub receipt: Key,
    /// The token account to be paid.
    pub payout_account: Key,
    /// The token program of the deposit's mint.
    pub token_program: Key,
    /// The index of this instruction's signature check, where the rules
    /// have the instruction name it (`SignatureCheckLocation::NamedIndex`).
    pub signature_check_index: Option<u16>,
}

impl Redeem {
    /// The instruction that redeems `ticket` at `program`, with every
    /// address derived correctly, on the original token program, and with
    /// no signature-check index.
    ///
    /// `ticket.program` is not consulted. The program hashes its own
    /// address, so a ticket made for another program yields an instruction
    /// whose hash the creator never signed.
    pub fn new(program: &Key, ticket: &Ticket, rand: [u8; 32], payout_account: Key) -> Self {
        let deposit = deposit_address(program, &ticket.creator);
        let mut instruction = Self {
            creator: ticket.creator,
            recipient: ticket.recipient,
            rand,
            nonce: ticket.nonce,
            face_value: ticket.face_value,
            win_prob: ticket.win_prob,
            decay_start: ticket.decay_start,
            expiry: ticket.expiry,
            deposit,
            fund: fund_address(program, &deposit),
            escrow: escrow_address(program, &deposit),
            receipt: [0; 32],
            payout_account,
            token_program: TOKEN_PROGRAM,
            signature_check_index: None,
        };
        instruction.receipt = receipt_address(program, &instruction.ticket_hash(program));
        instruction
    }

    /// The ticket hash as the program at `program` computes it from this
    /// instruction (Appendix D.6, step 1): from the supplied fields, the
    /// program's own address, and the recipient that must have signed.
    pub fn ticket_hash(&self, program: &Key) -> Digest {
        Ticket {
            program: *program,
            creator: self.creator,
            recipient: self.recipient,
            rand_hash: commitment::<Sha2>(&self.rand),
            nonce: self.nonce,
            face_value: self.face_value,
            win_prob: self.win_prob,
            decay_start: self.decay_start,
            expiry: self.expiry,
            creator_sig: [0; 64],
        }
        .hash::<Sha2>()
    }
}

/// Pays toward a claim from the ticket fund. Needs no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettleClaim {
    /// The hash of the ticket whose receipt records the claim.
    pub ticket_hash: Digest,
    /// The receipt.
    pub receipt: Key,
    /// The creator key of the deposit that owes.
    pub creator: Key,
    /// The deposit record.
    pub deposit: Key,
    /// The deposit's ticket fund.
    pub fund: Key,
    /// The token account to be paid. Must be the one in the receipt.
    pub payout_account: Key,
    /// The token program of the deposit's mint.
    pub token_program: Key,
}

/// Closes a receipt after the ticket's expiry, once nothing is owed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseReceipt {
    /// The hash of the ticket the receipt is for.
    pub ticket_hash: Digest,
    /// The receipt.
    pub receipt: Key,
    /// Where the storage deposit is to go. Must be the account that paid
    /// it.
    pub rent_to: Key,
}

/// What a redemption did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Redeemed {
    /// The ticket hash, which names the receipt.
    pub ticket_hash: Digest,
    /// The payout after decay.
    pub payout: u64,
    /// What was transferred to the payout account.
    pub paid: u64,
    /// What was recorded as a claim: `payout - paid`.
    pub owed: u64,
    /// Whether the fund fell short, so that the escrow was burned.
    pub slashed: bool,
    /// What the escrow held when it was burned. Zero if it was not burned
    /// or was already empty.
    pub burned: u64,
}

/// What a successful instruction did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The instruction was not addressed to the payment program.
    Outside,
    /// A deposit was opened.
    DepositOpened,
    /// A deposit was closed and its storage deposit returned.
    DepositClosed {
        /// Lamports returned to the owner key.
        rent: u64,
    },
    /// A withdrawal request was recorded.
    WithdrawalRequested {
        /// The first slot at which it can be completed.
        unlock_slot: u64,
    },
    /// The pending withdrawal request was removed.
    WithdrawalCanceled,
    /// The pending withdrawal was carried out.
    WithdrawalCompleted {
        /// Moved from the ticket fund.
        fund_amount: u64,
        /// Moved from the penalty escrow.
        escrow_amount: u64,
    },
    /// A ticket was redeemed.
    Redeemed(Redeemed),
    /// Tokens were paid toward a claim.
    ClaimSettled {
        /// What was transferred.
        paid: u64,
        /// What the receipt still records as owed.
        still_owed: u64,
    },
    /// A receipt was closed and its storage deposit returned.
    ReceiptClosed {
        /// Lamports returned to the payer.
        rent: u64,
    },
}
