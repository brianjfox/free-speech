//! Shared fixtures: a ledger whose every step is checked, customers with
//! real Ed25519 ticket keys, and tickets signed for real.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fsp_wire::hash::{Digest, Sha2};
use fsp_wire::ticket::{Ticket, commitment};

use crate::error::{Error, TxError};
use crate::instruction::{
    CancelWithdrawal, CloseDeposit, CloseReceipt, CompleteWithdrawal, Instruction, Key,
    OpenDeposit, Outcome, Redeem, Redeemed, RequestWithdrawal, SettleClaim, SignatureCheck,
    TOKEN_PROGRAM, Transaction, TxInstruction, WithdrawalRequest,
};
use crate::invariants::{check_invariants, check_step};
use crate::ledger::{Deposit, Ed25519Verifier, Ledger};
use crate::params::Params;

/// The program address the tests deploy at.
pub(super) const PROGRAM: Key = [0xA1; 32];
/// The mint most deposits use.
pub(super) const MINT: Key = [0xB1; 32];
/// A second mint, for accounts of the wrong one.
pub(super) const OTHER_MINT: Key = [0xB2; 32];
/// Lamports given to every key that may have to pay a storage deposit.
pub(super) const LAMPORTS: u64 = 1_000_000_000;

/// The built-in Ed25519 program, played by `ed25519-dalek`.
pub(super) struct Dalek;

impl Ed25519Verifier for Dalek {
    fn verify(&self, public_key: &Key, message: &[u8], signature: &[u8; 64]) -> bool {
        VerifyingKey::from_bytes(public_key).is_ok_and(|key| {
            key.verify(message, &Signature::from_bytes(signature))
                .is_ok()
        })
    }
}

/// A key that signs nothing cryptographic: an owner, a seller, an account
/// address.
pub(super) fn key(kind: u8, n: u8) -> Key {
    let mut out = [kind; 32];
    out[0] = n;
    out[31] = n;
    out
}

/// Signs `message` with the Ed25519 secret `secret`.
pub(super) fn sign(secret: &[u8; 32], message: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(secret).sign(message).to_bytes()
}

/// A customer: a ticket key with its secret, an owner key, and a wallet
/// token account owned by the owner key.
#[derive(Debug, Clone, Copy)]
pub(super) struct Customer {
    pub secret: [u8; 32],
    pub creator: Key,
    pub owner: Key,
    pub wallet: Key,
}

/// A seller: a key that signs redemptions and a wallet it owns.
#[derive(Debug, Clone, Copy)]
pub(super) struct Seller {
    pub key: Key,
    pub wallet: Key,
}

/// A ledger with fixtures, every step of which is checked.
pub(super) struct World {
    pub ledger: Ledger,
    /// Whether [`World::run`] also checks that simulation predicts each
    /// result. On unless a long test turns it off for some steps to save
    /// time.
    pub simulate: bool,
    nonce: u64,
}

impl World {
    /// A ledger at [`PROGRAM`] with two mints on the original token
    /// program.
    pub fn new(params: Params) -> Self {
        Self::at(PROGRAM, params)
    }

    /// The same at another program address.
    pub fn at(program: Key, params: Params) -> Self {
        let mut ledger = Ledger::new(program, params);
        assert!(ledger.create_mint(MINT, TOKEN_PROGRAM));
        assert!(ledger.create_mint(OTHER_MINT, TOKEN_PROGRAM));
        Self {
            ledger,
            simulate: true,
            nonce: 0,
        }
    }

    /// Customer number `n`, with `tokens` of [`MINT`] in its wallet and
    /// no deposit yet.
    pub fn customer(&mut self, n: u8, tokens: u64) -> Customer {
        let secret = [n.wrapping_add(1); 32];
        let customer = Customer {
            secret,
            creator: SigningKey::from_bytes(&secret).verifying_key().to_bytes(),
            owner: key(0xC0, n),
            wallet: key(0xC1, n),
        };
        self.wallet(customer.wallet, customer.owner, MINT, tokens);
        self.ledger.airdrop(customer.owner, LAMPORTS);
        self.ledger.airdrop(customer.creator, LAMPORTS);
        self.check();
        customer
    }

    /// Customer number `n` with an open deposit holding `fund` and
    /// `escrow`, and `spare` tokens left in its wallet.
    pub fn opened(&mut self, n: u8, fund: u64, escrow: u64, spare: u64) -> Customer {
        let customer = self.customer(n, fund + escrow + spare);
        self.open(&customer).unwrap();
        self.fund(&customer, fund, escrow);
        customer
    }

    /// Seller number `n`, with an empty wallet of [`MINT`].
    pub fn seller(&mut self, n: u8) -> Seller {
        let seller = Seller {
            key: key(0xD0, n),
            wallet: key(0xD1, n),
        };
        self.wallet(seller.wallet, seller.key, MINT, 0);
        self.ledger.airdrop(seller.key, LAMPORTS);
        self.check();
        seller
    }

    /// Creates a wallet token account holding `tokens`.
    pub fn wallet(&mut self, address: Key, owner: Key, mint: Key, tokens: u64) {
        assert!(self.ledger.create_token_account(address, owner, mint));
        assert!(self.ledger.mint_to(&address, tokens));
        self.check();
    }

    /// The open-deposit instruction for `c`, correctly formed, paid for
    /// by the owner key.
    pub fn open_instruction(&self, c: &Customer) -> OpenDeposit {
        OpenDeposit::new(self.ledger.program_id(), c.creator, c.owner, MINT, c.owner)
    }

    /// Opens the deposit of `c`, signed by both of its keys.
    pub fn open(&mut self, c: &Customer) -> Result<Outcome, Error> {
        let open = self.open_instruction(c);
        self.pay(&[c.creator, c.owner], Instruction::OpenDeposit(open))
    }

    /// Sends tokens from the customer's wallet to its fund and escrow by
    /// ordinary transfers.
    pub fn fund(&mut self, c: &Customer, fund: u64, escrow: u64) {
        let deposit = self.deposit(c);
        self.transfer(c.owner, c.wallet, deposit.fund, fund)
            .unwrap();
        self.transfer(c.owner, c.wallet, deposit.escrow, escrow)
            .unwrap();
    }

    /// An ordinary token transfer signed by `signer`.
    pub fn transfer(&mut self, signer: Key, from: Key, to: Key, amount: u64) -> Result<(), Error> {
        self.run(&Transaction::new(
            &[signer],
            vec![TxInstruction::TokenTransfer { from, to, amount }],
        ))
        .map(|_| ())
        .map_err(|e| e.error)
    }

    /// The deposit record of `c`.
    pub fn deposit(&self, c: &Customer) -> Deposit {
        *self
            .ledger
            .deposit(&c.creator)
            .expect("the deposit is open")
    }

    /// What the fund of `c` holds.
    pub fn fund_of(&self, c: &Customer) -> u64 {
        self.ledger.balance(&self.deposit(c).fund)
    }

    /// What the escrow of `c` holds.
    pub fn escrow_of(&self, c: &Customer) -> u64 {
        self.ledger.balance(&self.deposit(c).escrow)
    }

    /// Puts newly minted tokens straight into the fund of `c`.
    pub fn fund_from_nowhere(&mut self, c: &Customer, amount: u64) {
        let fund = self.deposit(c).fund;
        assert!(self.ledger.mint_to(&fund, amount));
        self.check();
    }

    /// Moves time forward.
    pub fn advance(&mut self, slots: u64) {
        self.ledger.advance_slots(slots);
        self.check();
    }

    /// Asserts the state invariants.
    pub fn check(&self) {
        if let Err(violation) = check_invariants(&self.ledger) {
            panic!("{violation:?}");
        }
    }

    /// Runs a transaction with the built-in Ed25519 program played for
    /// real, and checks after every instruction that the step rules and
    /// the invariants hold, that a failure changed nothing, and that
    /// simulation predicted the result (PGM-15).
    pub fn run(&mut self, tx: &Transaction) -> Result<Vec<Outcome>, TxError> {
        let before = self.ledger.clone();
        let mut violations = Vec::new();
        let result = {
            let mut observer = |was: &Ledger, is: &Ledger, index: usize, outcome: &Outcome| {
                if let Err(v) = check_step(was, is, &tx.signers, &tx.instructions[index], outcome) {
                    violations.push(v);
                }
                if let Err(v) = check_invariants(is) {
                    violations.push(v);
                }
            };
            self.ledger
                .execute_observed(tx, &Dalek, Some(&mut observer))
        };
        assert!(violations.is_empty(), "{violations:#?}\nin {tx:#?}");
        if result.is_err() {
            assert!(
                self.ledger == before,
                "a failed transaction changed the ledger: {tx:#?}"
            );
        }
        if self.simulate {
            assert_eq!(before.simulate(tx, &Dalek), result, "simulation disagreed");
        }
        self.check();
        result
    }

    /// Runs one instruction to the payment program as a transaction of
    /// its own.
    pub fn pay(&mut self, signers: &[Key], instruction: Instruction) -> Result<Outcome, Error> {
        self.run(&Transaction::new(
            signers,
            vec![TxInstruction::Payment(instruction)],
        ))
        .map(|outcomes| outcomes[0])
        .map_err(|e| e.error)
    }

    /// A fresh 32-byte value, different on every call.
    pub fn fresh(&mut self) -> [u8; 32] {
        self.nonce += 1;
        commitment::<Sha2>(&{
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&self.nonce.to_le_bytes());
            seed
        })
    }

    /// A ticket from `c` to `recipient`, signed for real, with the random
    /// value the recipient would hold.
    pub fn ticket(
        &mut self,
        c: &Customer,
        recipient: Key,
        face_value: u64,
        win_prob: u64,
        decay_start: u64,
        expiry: u64,
    ) -> (Ticket, [u8; 32]) {
        let rand = self.fresh();
        let mut ticket = Ticket {
            program: *self.ledger.program_id(),
            creator: c.creator,
            recipient,
            rand_hash: commitment::<Sha2>(&rand),
            nonce: self.fresh(),
            face_value,
            win_prob,
            decay_start,
            expiry,
            creator_sig: [0; 64],
        };
        ticket.creator_sig = sign(&c.secret, &ticket.hash::<Sha2>());
        (ticket, rand)
    }

    /// A ticket that is certain to win, with decay and expiry far off.
    pub fn winner(&mut self, c: &Customer, recipient: Key, face_value: u64) -> (Ticket, [u8; 32]) {
        let slot = self.ledger.slot();
        self.ticket(
            c,
            recipient,
            face_value,
            u64::MAX,
            slot + 1_000,
            slot + 2_000,
        )
    }

    /// The redeem instruction for `ticket`, correctly formed.
    pub fn redeem_instruction(&self, ticket: &Ticket, rand: [u8; 32], payout: Key) -> Redeem {
        Redeem::new(self.ledger.program_id(), ticket, rand, payout)
    }

    /// The usual redeeming transaction: the signature check, then the
    /// redeem instruction, signed by the recipient.
    pub fn redeem_tx(&self, ticket: &Ticket, rand: [u8; 32], payout: Key) -> Transaction {
        redeem_tx_with(ticket, self.redeem_instruction(ticket, rand, payout))
    }

    /// Redeems `ticket` in the usual way.
    pub fn redeem(
        &mut self,
        ticket: &Ticket,
        rand: [u8; 32],
        payout: Key,
    ) -> Result<Redeemed, Error> {
        let tx = self.redeem_tx(ticket, rand, payout);
        self.redeem_with(&tx)
    }

    /// Runs a redeeming transaction and returns its last outcome.
    pub fn redeem_with(&mut self, tx: &Transaction) -> Result<Redeemed, Error> {
        match self.run(tx) {
            Ok(outcomes) => match outcomes.last() {
                Some(Outcome::Redeemed(redeemed)) => Ok(*redeemed),
                other => panic!("not a redemption: {other:?}"),
            },
            Err(e) => Err(e.error),
        }
    }
}

/// The signature check a correct redeemer supplies for `ticket`.
pub(super) fn check_for(ticket: &Ticket) -> SignatureCheck {
    SignatureCheck::canonical(ticket.creator, &ticket.hash::<Sha2>(), ticket.creator_sig)
}

/// The usual redeeming transaction around a given redeem instruction.
pub(super) fn redeem_tx_with(ticket: &Ticket, redeem: Redeem) -> Transaction {
    Transaction::new(
        &[redeem.recipient],
        vec![
            TxInstruction::SignatureCheck(check_for(ticket)),
            TxInstruction::Payment(Instruction::Redeem(redeem)),
        ],
    )
}

/// Small delays and intervals, so that tests can cross them in a few
/// slots. Everything else is the provisional default.
pub(super) fn params() -> Params {
    Params {
        withdrawal_delay: 100,
        decay_interval: 10,
        ..Params::default()
    }
}

impl World {
    /// Submits a withdrawal request for the deposit of `c`.
    pub fn request(
        &mut self,
        c: &Customer,
        signer: Key,
        request: WithdrawalRequest,
    ) -> Result<Outcome, Error> {
        let deposit = self.deposit(c).address;
        self.pay(
            &[signer],
            Instruction::RequestWithdrawal(RequestWithdrawal {
                creator: c.creator,
                deposit,
                request,
            }),
        )
    }

    /// Submits a cancel for the deposit of `c`.
    pub fn cancel(&mut self, c: &Customer, signer: Key) -> Result<Outcome, Error> {
        let deposit = self.deposit(c).address;
        self.pay(
            &[signer],
            Instruction::CancelWithdrawal(CancelWithdrawal {
                creator: c.creator,
                deposit,
            }),
        )
    }

    /// The complete-withdrawal instruction for `c`, correctly formed.
    pub fn complete_instruction(&self, c: &Customer, destination: Key) -> CompleteWithdrawal {
        let deposit = self.deposit(c);
        CompleteWithdrawal {
            creator: c.creator,
            deposit: deposit.address,
            fund: deposit.fund,
            escrow: deposit.escrow,
            destination,
            token_program: TOKEN_PROGRAM,
        }
    }

    /// Submits a completion to the customer's own wallet.
    pub fn complete(&mut self, c: &Customer, signer: Key) -> Result<Outcome, Error> {
        let complete = self.complete_instruction(c, c.wallet);
        self.pay(&[signer], Instruction::CompleteWithdrawal(complete))
    }

    /// Submits a close for the deposit of `c`, with the storage deposit
    /// going to the owner key.
    pub fn close_deposit(&mut self, c: &Customer, signer: Key) -> Result<Outcome, Error> {
        let deposit = self.deposit(c).address;
        self.pay(
            &[signer],
            Instruction::CloseDeposit(CloseDeposit {
                creator: c.creator,
                deposit,
                rent_to: c.owner,
            }),
        )
    }

    /// The settle instruction for the receipt of `ticket_hash`, correctly
    /// formed.
    pub fn settle_instruction(&self, ticket_hash: &Digest) -> SettleClaim {
        let receipt = self.ledger.receipt(ticket_hash).expect("a receipt");
        let deposit = self.ledger.deposit(&receipt.creator).expect("a deposit");
        SettleClaim {
            ticket_hash: *ticket_hash,
            receipt: receipt.address,
            creator: receipt.creator,
            deposit: deposit.address,
            fund: deposit.fund,
            payout_account: receipt.payout_account,
            token_program: TOKEN_PROGRAM,
        }
    }

    /// Submits a settle, signed by no one.
    pub fn settle(&mut self, ticket_hash: &Digest) -> Result<Outcome, Error> {
        let settle = self.settle_instruction(ticket_hash);
        self.pay(&[], Instruction::SettleClaim(settle))
    }

    /// The close-receipt instruction for `ticket_hash`, correctly formed.
    pub fn close_receipt_instruction(&self, ticket_hash: &Digest) -> CloseReceipt {
        let receipt = self.ledger.receipt(ticket_hash).expect("a receipt");
        CloseReceipt {
            ticket_hash: *ticket_hash,
            receipt: receipt.address,
            rent_to: receipt.payer,
        }
    }

    /// Submits a close for the receipt of `ticket_hash`.
    pub fn close_receipt(&mut self, ticket_hash: &Digest, signer: Key) -> Result<Outcome, Error> {
        let close = self.close_receipt_instruction(ticket_hash);
        self.pay(&[signer], Instruction::CloseReceipt(close))
    }

    /// A customer who has overspent: a fund of 100 and an escrow of 50,
    /// against which a seller has redeemed a winner of 150. The seller was
    /// paid 100, the escrow was burned, and 50 is owed. Returns the
    /// customer (with 1,000 spare tokens in its wallet), the seller, and
    /// the ticket hash.
    pub fn slashed(&mut self) -> (Customer, Seller, Digest) {
        let customer = self.opened(1, 100, 50, 1_000);
        let seller = self.seller(1);
        let (ticket, rand) = self.winner(&customer, seller.key, 150);
        let redeemed = self.redeem(&ticket, rand, seller.wallet).unwrap();
        assert_eq!(
            (
                redeemed.paid,
                redeemed.owed,
                redeemed.burned,
                redeemed.slashed
            ),
            (100, 50, 50, true)
        );
        (customer, seller, redeemed.ticket_hash)
    }
}
