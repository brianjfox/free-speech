//! Tests of the payment program in a Solana virtual machine.
//!
//! The tests are in `tests/`. They load the program as built for the
//! chain, so it must be built first:
//!
//! ```text
//! cargo build-sbf --manifest-path programs/payment/program/Cargo.toml --features bpf-entrypoint
//! ```

// The virtual machine's result type is large, and it is the natural thing
// for these helpers to return.
#![allow(clippy::result_large_err)]

use std::path::PathBuf;

use ed25519_dalek::{Signer as _, SigningKey};
use fsp_payment::instruction::{
    CANCEL_WITHDRAWAL, CLOSE_RECEIPT, COMPLETE_WITHDRAWAL, OPEN_DEPOSIT, REDEEM,
    REQUEST_WITHDRAWAL, SETTLE_CLAIM, VerifyTicket,
};
use fsp_payment::sigcheck::{ED25519_PROGRAM, check_data};
use fsp_payment::state::{
    Deposit, Receipt, deposit_address, escrow_address, fund_address, receipt_address,
};
use fsp_wire::hash::Sha2;
use fsp_wire::ticket::{Ticket, commitment};
use litesvm::LiteSVM;
use litesvm::types::TransactionResult;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;

/// Address of the instructions sysvar.
pub const INSTRUCTIONS_SYSVAR: Address =
    Address::from_str_const("Sysvar1nstructions1111111111111111111111111");

/// The address the program is loaded at in tests.
pub const PROGRAM: Address = Address::new_from_array([0xF5; 32]);

/// The program as built for the chain.
pub fn program_bytes() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/fsp_payment.so");
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}. Build the program first: cargo build-sbf --manifest-path \
             programs/payment/program/Cargo.toml --features bpf-entrypoint",
            path.display()
        )
    })
}

/// A virtual machine with the program loaded, a funded recipient, and a
/// customer's ticket key.
pub struct World {
    /// The machine.
    pub svm: LiteSVM,
    /// The seller who redeems, and who pays the transaction fees.
    pub recipient: Keypair,
    /// The customer's ticket key.
    pub creator: SigningKey,
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

impl World {
    /// Creates the world at slot 1,000.
    pub fn new() -> Self {
        let mut svm = LiteSVM::new();
        svm.add_program(PROGRAM, &program_bytes()).unwrap();
        let recipient = Keypair::new();
        svm.airdrop(&recipient.pubkey(), 10_000_000_000).unwrap();
        svm.warp_to_slot(1_000);
        Self {
            svm,
            recipient,
            creator: SigningKey::from_bytes(&[0xC7; 32]),
        }
    }

    /// The creator's public key.
    pub fn creator_key(&self) -> [u8; 32] {
        self.creator.verifying_key().to_bytes()
    }

    /// A ticket from the creator to the recipient that certainly wins and
    /// is good until slot 2,000, with its random value.
    pub fn winning_ticket(&self, nonce: u8) -> (Ticket, [u8; 32]) {
        let rand = [nonce ^ 0x5A; 32];
        let mut ticket = Ticket {
            program: PROGRAM.to_bytes(),
            creator: self.creator_key(),
            recipient: self.recipient.pubkey().to_bytes(),
            rand_hash: commitment::<Sha2>(&rand),
            nonce: [nonce; 32],
            face_value: 1_000_000,
            win_prob: u64::MAX,
            decay_start: 1_500,
            expiry: 2_000,
            creator_sig: [0; 64],
        };
        ticket.creator_sig = self.creator.sign(&ticket.hash::<Sha2>()).to_bytes();
        (ticket, rand)
    }

    /// Sends a transaction signed and paid for by the recipient.
    pub fn send(&mut self, instructions: &[Instruction]) -> TransactionResult {
        self.send_signed(instructions, &[])
    }

    /// Sends a transaction paid for by the recipient and signed by it and
    /// by `others`.
    pub fn send_signed(
        &mut self,
        instructions: &[Instruction],
        others: &[&Keypair],
    ) -> TransactionResult {
        let mut signers: Vec<&Keypair> = vec![&self.recipient];
        signers.extend(others);
        // A fresh blockhash each time, so that a transaction repeated in
        // a test is not refused as a duplicate.
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            instructions,
            Some(&self.recipient.pubkey()),
            &signers,
            self.svm.latest_blockhash(),
        );
        self.svm.send_transaction(tx)
    }
}

/// The signature check in the one accepted form.
pub fn signature_check(key: &[u8; 32], signature: &[u8; 64], message: &[u8; 32]) -> Instruction {
    ed25519_instruction(check_data(key, signature, message).to_vec())
}

/// The creator's signature check for a ticket, as a client builds it.
pub fn ticket_check(ticket: &Ticket) -> Instruction {
    signature_check(&ticket.creator, &ticket.creator_sig, &ticket.hash::<Sha2>())
}

/// An instruction to the built-in Ed25519 program with arbitrary data.
pub fn ed25519_instruction(data: Vec<u8>) -> Instruction {
    Instruction {
        program_id: ED25519_PROGRAM,
        accounts: vec![],
        data,
    }
}

/// The instruction that verifies a ticket, as a client builds it.
pub fn verify(ticket: &Ticket, rand: [u8; 32]) -> Instruction {
    verify_with(
        ticket,
        rand,
        &Address::new_from_array(ticket.recipient),
        true,
        INSTRUCTIONS_SYSVAR,
    )
}

/// The same with the recipient account, its signer flag, and the account
/// passed as the instructions sysvar chosen by the caller.
pub fn verify_with(
    ticket: &Ticket,
    rand: [u8; 32],
    recipient: &Address,
    signs: bool,
    sysvar: Address,
) -> Instruction {
    let args = VerifyTicket {
        creator: ticket.creator,
        rand,
        nonce: ticket.nonce,
        face_value: ticket.face_value,
        win_prob: ticket.win_prob,
        decay_start: ticket.decay_start,
        expiry: ticket.expiry,
    };
    Instruction {
        program_id: PROGRAM,
        accounts: vec![
            AccountMeta {
                pubkey: *recipient,
                is_signer: signs,
                is_writable: false,
            },
            AccountMeta::new_readonly(sysvar, false),
        ],
        data: args.encode().to_vec(),
    }
}

/// Address of the original token program.
pub const TOKEN_PROGRAM: Address =
    Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
/// Address of the newer token program.
pub const NEWER_TOKEN_PROGRAM: Address =
    Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
/// Address of the system program.
pub const SYSTEM_PROGRAM: Address = Address::new_from_array([0; 32]);

/// The three addresses of a creator key's deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositAddresses {
    /// The record.
    pub deposit: Address,
    /// The ticket fund.
    pub fund: Address,
    /// The penalty escrow.
    pub escrow: Address,
}

impl DepositAddresses {
    /// Derives them as the program does.
    pub fn of(creator: &Address) -> Self {
        let (deposit, _) = deposit_address(&PROGRAM, creator.as_array());
        Self {
            deposit,
            fund: fund_address(&PROGRAM, &deposit).0,
            escrow: escrow_address(&PROGRAM, &deposit).0,
        }
    }
}

/// The accounts of an open-deposit instruction, so that a test can put
/// any one of them wrong.
#[derive(Debug, Clone)]
pub struct OpenDeposit {
    /// Who pays.
    pub payer: Address,
    /// The ticket key, and whether it signs.
    pub creator: (Address, bool),
    /// The owner key, and whether it signs.
    pub owner: (Address, bool),
    /// The three addresses.
    pub at: DepositAddresses,
    /// The mint.
    pub mint: Address,
    /// The token program.
    pub token_program: Address,
}

impl OpenDeposit {
    /// The instruction as an honest client builds it.
    pub fn new(payer: &Address, creator: &Address, owner: &Address, mint: &Address) -> Self {
        Self {
            payer: *payer,
            creator: (*creator, true),
            owner: (*owner, true),
            at: DepositAddresses::of(creator),
            mint: *mint,
            token_program: TOKEN_PROGRAM,
        }
    }

    /// The instruction.
    pub fn instruction(&self) -> Instruction {
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta::new(self.payer, true),
                AccountMeta::new_readonly(self.creator.0, self.creator.1),
                AccountMeta::new_readonly(self.owner.0, self.owner.1),
                AccountMeta::new(self.at.deposit, false),
                AccountMeta::new(self.at.fund, false),
                AccountMeta::new(self.at.escrow, false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
                AccountMeta::new_readonly(self.token_program, false),
            ],
            data: vec![OPEN_DEPOSIT],
        }
    }
}

/// A withdrawal request signed by `owner`.
pub fn request_withdrawal(
    owner: &Address,
    deposit: &Address,
    fund: u64,
    escrow: u64,
) -> Instruction {
    let mut data = vec![REQUEST_WITHDRAWAL];
    data.extend_from_slice(&fund.to_le_bytes());
    data.extend_from_slice(&escrow.to_le_bytes());
    Instruction {
        program_id: PROGRAM,
        accounts: vec![
            AccountMeta::new_readonly(*owner, true),
            AccountMeta::new(*deposit, false),
        ],
        data,
    }
}

/// A cancellation signed by `owner`.
pub fn cancel_withdrawal(owner: &Address, deposit: &Address) -> Instruction {
    Instruction {
        program_id: PROGRAM,
        accounts: vec![
            AccountMeta::new_readonly(*owner, true),
            AccountMeta::new(*deposit, false),
        ],
        data: vec![CANCEL_WITHDRAWAL],
    }
}

/// A completion signed by `owner`, paying `destination`.
pub fn complete_withdrawal(
    owner: &Address,
    at: &DepositAddresses,
    destination: &Address,
) -> Instruction {
    Instruction {
        program_id: PROGRAM,
        accounts: vec![
            AccountMeta::new_readonly(*owner, true),
            AccountMeta::new(at.deposit, false),
            AccountMeta::new(at.fund, false),
            AccountMeta::new(at.escrow, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM, false),
        ],
        data: vec![COMPLETE_WITHDRAWAL],
    }
}

/// A transfer by the token program itself, which is how a deposit is
/// funded and how anyone would try to take from one.
pub fn token_transfer(
    from: &Address,
    to: &Address,
    authority: &Address,
    amount: u64,
) -> Instruction {
    let mut data = vec![3];
    data.extend_from_slice(&amount.to_le_bytes());
    Instruction {
        program_id: TOKEN_PROGRAM,
        accounts: vec![
            AccountMeta::new(*from, false),
            AccountMeta::new(*to, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

impl World {
    /// Puts a mint with nine decimals and no authorities at a new
    /// address, as the real token is planned to be.
    pub fn add_mint(&mut self) -> Address {
        let mint = Keypair::new().pubkey();
        let mut data = vec![0u8; 82];
        data[36..44].copy_from_slice(&1_000_000_000_000_000_000u64.to_le_bytes());
        data[44] = 9;
        data[45] = 1;
        self.put(mint, data, TOKEN_PROGRAM);
        mint
    }

    /// Puts a token account holding `amount` at a new address.
    pub fn add_token_account(&mut self, mint: &Address, owner: &Address, amount: u64) -> Address {
        let at = Keypair::new().pubkey();
        let mut data = vec![0u8; 165];
        data[..32].copy_from_slice(mint.as_array());
        data[32..64].copy_from_slice(owner.as_array());
        data[64..72].copy_from_slice(&amount.to_le_bytes());
        data[108] = 1;
        self.put(at, data, TOKEN_PROGRAM);
        at
    }

    /// Puts an account with the given data and owner at an address.
    pub fn put(&mut self, at: Address, data: Vec<u8>, owner: Address) {
        let lamports = self.svm.minimum_balance_for_rent_exemption(data.len());
        self.svm
            .set_account(
                at,
                Account {
                    lamports,
                    data,
                    owner,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }

    /// The balance of a token account.
    pub fn tokens(&self, at: &Address) -> u64 {
        let account = self.svm.get_account(at).expect("token account exists");
        assert_eq!(account.owner, TOKEN_PROGRAM);
        u64::from_le_bytes(account.data[64..72].try_into().unwrap())
    }

    /// The deposit record at an address, as the program wrote it.
    pub fn deposit(&self, at: &Address) -> Deposit {
        let account = self.svm.get_account(at).expect("deposit exists");
        assert_eq!(account.owner, PROGRAM);
        Deposit::decode(&account.data).expect("a well-formed record")
    }

    /// The present slot.
    pub fn slot(&self) -> u64 {
        self.svm.get_sysvar::<solana_clock::Clock>().slot
    }
}

/// The accounts of a redeem instruction, so that a test can put any one
/// of them wrong.
#[derive(Debug, Clone)]
pub struct Redeem {
    /// The ticket.
    pub ticket: Ticket,
    /// Its random value.
    pub rand: [u8; 32],
    /// The recipient account, and whether it signs.
    pub recipient: (Address, bool),
    /// The deposit's three addresses.
    pub at: DepositAddresses,
    /// The mint.
    pub mint: Address,
    /// The receipt.
    pub receipt: Address,
    /// The token account to be paid.
    pub payout_account: Address,
}

impl Redeem {
    /// The instruction as an honest seller builds it.
    pub fn new(ticket: &Ticket, rand: [u8; 32], mint: &Address, payout_account: &Address) -> Self {
        Self {
            ticket: *ticket,
            rand,
            recipient: (Address::new_from_array(ticket.recipient), true),
            at: DepositAddresses::of(&Address::new_from_array(ticket.creator)),
            mint: *mint,
            receipt: receipt_of(ticket),
            payout_account: *payout_account,
        }
    }

    /// The instruction.
    pub fn instruction(&self) -> Instruction {
        let args = VerifyTicket {
            creator: self.ticket.creator,
            rand: self.rand,
            nonce: self.ticket.nonce,
            face_value: self.ticket.face_value,
            win_prob: self.ticket.win_prob,
            decay_start: self.ticket.decay_start,
            expiry: self.ticket.expiry,
        };
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta {
                    pubkey: self.recipient.0,
                    is_signer: self.recipient.1,
                    is_writable: true,
                },
                AccountMeta::new(self.at.deposit, false),
                AccountMeta::new(self.at.fund, false),
                AccountMeta::new(self.at.escrow, false),
                AccountMeta::new(self.mint, false),
                AccountMeta::new(self.receipt, false),
                AccountMeta::new(self.payout_account, false),
                AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
                AccountMeta::new_readonly(TOKEN_PROGRAM, false),
            ],
            data: args.encode_as(REDEEM).to_vec(),
        }
    }

    /// The signature check and the instruction, as one transaction's
    /// worth.
    pub fn with_check(&self) -> [Instruction; 2] {
        [ticket_check(&self.ticket), self.instruction()]
    }
}

/// Address of the receipt of a ticket for the test program.
pub fn receipt_of(ticket: &Ticket) -> Address {
    receipt_address(&PROGRAM, &ticket.hash::<Sha2>()).0
}

/// Pays toward the claim on a receipt. Needs no signature of its own.
pub fn settle_claim(
    receipt: &Address,
    at: &DepositAddresses,
    payout_account: &Address,
) -> Instruction {
    Instruction {
        program_id: PROGRAM,
        accounts: vec![
            AccountMeta::new(*receipt, false),
            AccountMeta::new(at.deposit, false),
            AccountMeta::new(at.fund, false),
            AccountMeta::new(*payout_account, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM, false),
        ],
        data: vec![SETTLE_CLAIM],
    }
}

/// Closes a receipt, signed by `payer`.
pub fn close_receipt(payer: &Address, receipt: &Address) -> Instruction {
    Instruction {
        program_id: PROGRAM,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*receipt, false),
        ],
        data: vec![CLOSE_RECEIPT],
    }
}

impl World {
    /// The creator key as a transaction signer.
    pub fn creator_keypair(&self) -> Keypair {
        Keypair::new_from_array(self.creator.to_bytes())
    }

    /// A signed ticket from the creator to the recipient with the given
    /// terms, and its random value.
    pub fn ticket(
        &self,
        nonce: u8,
        face_value: u64,
        win_prob: u64,
        decay_start: u64,
        expiry: u64,
    ) -> (Ticket, [u8; 32]) {
        let (mut ticket, rand) = self.winning_ticket(nonce);
        ticket.face_value = face_value;
        ticket.win_prob = win_prob;
        ticket.decay_start = decay_start;
        ticket.expiry = expiry;
        ticket.creator_sig = self.creator.sign(&ticket.hash::<Sha2>()).to_bytes();
        (ticket, rand)
    }

    /// The receipt at an address, as the program wrote it.
    pub fn receipt(&self, at: &Address) -> Receipt {
        let account = self.svm.get_account(at).expect("receipt exists");
        assert_eq!(account.owner, PROGRAM);
        Receipt::decode(&account.data).expect("a well-formed receipt")
    }

    /// The supply of a mint.
    pub fn supply(&self, mint: &Address) -> u64 {
        let account = self.svm.get_account(mint).expect("mint exists");
        u64::from_le_bytes(account.data[36..44].try_into().unwrap())
    }
}
