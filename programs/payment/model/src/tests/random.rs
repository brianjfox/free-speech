//! Randomized sequences of instructions with the invariants checked after
//! every one.
//!
//! A generator with a fixed seed plays several customers and sellers
//! against one ledger: opening and funding deposits, issuing tickets
//! (signed for real), redeeming them honestly and dishonestly, overspending
//! until escrows are burned, settling claims, withdrawing, and closing
//! things, while slots advance. About a quarter of what it submits is
//! deliberately wrong. It does not predict results. The step rules and
//! invariants, checked by [`World::run`] after each instruction, are the
//! judge.

use std::collections::BTreeMap;

use fsp_wire::hash::Digest;
use fsp_wire::ticket::Ticket;

use super::support::{Customer, LAMPORTS, MINT, OTHER_MINT, Seller, World, check_for, key};
use crate::error::TxError;
use crate::instruction::{
    CancelWithdrawal, CloseDeposit, CloseReceipt, CompleteWithdrawal, DataSource, Instruction, Key,
    OpenDeposit, Outcome, RequestWithdrawal, SettleClaim, TOKEN_PROGRAM, Transaction,
    TxInstruction, WithdrawalRequest, receipt_address,
};
use crate::params::{
    DecayFloor, Params, PayoutDestination, ReceiptCloser, SecondRequest, SignatureCheckLocation,
    WithdrawalAmounts,
};

/// SplitMix64: small, fast, and the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `0..n`.
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn index(&mut self, len: usize) -> usize {
        self.below(len as u64) as usize
    }
}

/// A ticket the generator has issued, with what its holder needs to
/// redeem it.
#[derive(Clone, Copy)]
struct Issued {
    ticket: Ticket,
    rand: [u8; 32],
    payout: Key,
}

/// What a run did.
#[derive(Default)]
struct Stats {
    /// Instructions submitted to the payment program, accepted or not.
    payment_instructions: u64,
    transactions: u64,
    accepted: BTreeMap<&'static str, u64>,
    rejected: BTreeMap<String, u64>,
    slashes: u64,
    burned: u64,
}

struct Sim {
    w: World,
    rng: Rng,
    customers: Vec<Customer>,
    /// The mint of each customer's deposit.
    mints: Vec<Key>,
    sellers: Vec<Seller>,
    pool: Vec<Issued>,
    spent: Vec<Issued>,
    stats: Stats,
}

/// The customer's or seller's wallet for `mint`.
fn wallet_of(n: usize, kind: u8, mint: Key) -> Key {
    key(if mint == MINT { kind } else { kind + 8 }, n as u8)
}

impl Sim {
    fn new(seed: u64, params: Params) -> Self {
        let mut w = World::new(params);
        let mut customers = Vec::new();
        let mut sellers = Vec::new();
        for n in 0..4 {
            let customer = w.customer(n, 50_000);
            w.wallet(
                wallet_of(n as usize, 0xC1, OTHER_MINT),
                customer.owner,
                OTHER_MINT,
                50_000,
            );
            customers.push(customer);
        }
        for n in 0..3 {
            let seller = w.seller(n);
            w.wallet(
                wallet_of(n as usize, 0xD1, OTHER_MINT),
                seller.key,
                OTHER_MINT,
                0,
            );
            sellers.push(seller);
        }
        Self {
            w,
            rng: Rng(seed),
            customers,
            // The last customer's deposit is in the other mint.
            mints: vec![MINT, MINT, MINT, OTHER_MINT],
            sellers,
            pool: Vec::new(),
            spent: Vec::new(),
            stats: Stats::default(),
        }
    }

    fn params(&self) -> Params {
        *self.w.ledger.params()
    }

    /// The addresses of customer `i`'s deposit, whether or not it is open.
    fn accounts(&self, i: usize) -> OpenDeposit {
        let c = &self.customers[i];
        OpenDeposit::new(
            self.w.ledger.program_id(),
            c.creator,
            c.owner,
            self.mints[i],
            c.owner,
        )
    }

    fn customer_wallet(&self, i: usize) -> Key {
        wallet_of(i, 0xC1, self.mints[i])
    }

    /// Someone who should not be signing for customer `i`.
    fn wrong_signer(&mut self, i: usize) -> Key {
        match self.rng.below(3) {
            0 => self.customers[i].creator,
            1 => self.sellers[self.rng.index(3)].key,
            _ => self.customers[(i + 1) % 4].owner,
        }
    }

    fn submit(&mut self, tx: Transaction) -> Result<Vec<Outcome>, TxError> {
        self.stats.transactions += 1;
        for instruction in &tx.instructions {
            if matches!(instruction, TxInstruction::Payment(_)) {
                self.stats.payment_instructions += 1;
            }
        }
        // Checking that simulation agrees costs a copy of the ledger, so
        // it is done for a sample of the steps.
        self.w.simulate = self.rng.below(8) == 0;
        let result = self.w.run(&tx);
        match &result {
            Ok(outcomes) => {
                for outcome in outcomes {
                    let name = match outcome {
                        Outcome::Outside => continue,
                        Outcome::DepositOpened => "open",
                        Outcome::DepositClosed { .. } => "close deposit",
                        Outcome::WithdrawalRequested { .. } => "request",
                        Outcome::WithdrawalCanceled => "cancel",
                        Outcome::WithdrawalCompleted { .. } => "complete",
                        Outcome::Redeemed(r) => {
                            if r.slashed {
                                self.stats.slashes += 1;
                                self.stats.burned += r.burned;
                            }
                            if r.owed > 0 {
                                "redeem with claim"
                            } else {
                                "redeem"
                            }
                        }
                        Outcome::ClaimSettled { .. } => "settle",
                        Outcome::ReceiptClosed { .. } => "close receipt",
                    };
                    *self.stats.accepted.entry(name).or_default() += 1;
                }
            }
            Err(e) => {
                *self
                    .stats
                    .rejected
                    .entry(format!("{:?}", e.error))
                    .or_default() += 1;
            }
        }
        result
    }

    fn pay(&mut self, signers: &[Key], instruction: Instruction) {
        let _ = self.submit(Transaction::new(
            signers,
            vec![TxInstruction::Payment(instruction)],
        ));
    }

    // -- The surroundings ------------------------------------------

    fn advance(&mut self) {
        let slots = match self.rng.below(100) {
            0..70 => self.rng.below(8),
            70..95 => self.rng.below(60),
            95..99 => self.rng.below(400),
            _ => self.params().withdrawal_delay.min(300_000),
        };
        self.w.advance(slots);
        // Keep everyone able to pay storage deposits, and no customer
        // permanently broke.
        for i in 0..4 {
            let wallet = self.customer_wallet(i);
            if self.w.ledger.balance(&wallet) < 500 {
                assert!(self.w.ledger.mint_to(&wallet, 20_000));
            }
            let owner = self.customers[i].owner;
            if self.w.ledger.lamports(&owner) < LAMPORTS / 2 {
                self.w.ledger.airdrop(owner, LAMPORTS);
            }
        }
        for seller in self.sellers.clone() {
            if self.w.ledger.lamports(&seller.key) < LAMPORTS / 2 {
                self.w.ledger.airdrop(seller.key, LAMPORTS);
            }
        }
        self.w.check();
    }

    /// A seller spends some of its earnings with a customer, so that
    /// tokens keep circulating.
    fn recycle(&mut self) {
        let s = self.rng.index(3);
        let c = self.rng.index(4);
        let from = wallet_of(s, 0xD1, self.mints[c]);
        let amount = self.rng.below(self.w.ledger.balance(&from) + 2);
        let to = self.customer_wallet(c);
        let signer = self.sellers[s].key;
        let _ = self.submit(Transaction::new(
            &[signer],
            vec![TxInstruction::TokenTransfer { from, to, amount }],
        ));
    }

    // -- Deposits --------------------------------------------------

    fn open(&mut self) {
        let i = self.rng.index(4);
        let c = self.customers[i];
        let open = self.accounts(i);
        let signers = match self.rng.below(10) {
            0 => vec![c.owner],
            1 => vec![c.creator],
            _ => vec![c.creator, c.owner],
        };
        self.pay(&signers, Instruction::OpenDeposit(open));
    }

    fn fund(&mut self) {
        let i = self.rng.index(4);
        let accounts = self.accounts(i);
        let to = if self.rng.chance(70) {
            accounts.fund
        } else {
            accounts.escrow
        };
        let amount = self.rng.below(6_000);
        let (signer, from) = if self.rng.chance(95) {
            (self.customers[i].owner, self.customer_wallet(i))
        } else {
            // A seller tops up a customer's deposit, or the customer
            // tries to pull tokens back out of its own fund.
            match self.rng.below(2) {
                0 => {
                    let s = self.rng.index(3);
                    (self.sellers[s].key, wallet_of(s, 0xD1, self.mints[i]))
                }
                _ => (self.customers[i].owner, accounts.fund),
            }
        };
        let to = if from == to { accounts.escrow } else { to };
        let _ = self.submit(Transaction::new(
            &[signer],
            vec![TxInstruction::TokenTransfer { from, to, amount }],
        ));
    }

    fn close_deposit(&mut self) {
        let i = self.rng.index(4);
        let c = self.customers[i];
        let signer = if self.rng.chance(85) {
            c.owner
        } else {
            self.wrong_signer(i)
        };
        let close = CloseDeposit {
            creator: c.creator,
            deposit: self.accounts(i).deposit,
            rent_to: if self.rng.chance(95) { c.owner } else { signer },
        };
        self.pay(&[signer], Instruction::CloseDeposit(close));
    }

    // -- Withdrawal ------------------------------------------------

    fn request(&mut self) {
        let i = self.rng.index(4);
        let c = self.customers[i];
        let named = WithdrawalRequest::Named {
            fund: self.rng.below(4) * self.rng.below(2_000),
            escrow: self.rng.below(3) * self.rng.below(1_000),
        };
        let usual_form = self.rng.chance(92);
        let request = match (self.params().withdrawal_amounts, usual_form) {
            (WithdrawalAmounts::Named, true) | (WithdrawalAmounts::Everything, false) => named,
            _ => WithdrawalRequest::Everything,
        };
        let signer = if self.rng.chance(85) {
            c.owner
        } else {
            self.wrong_signer(i)
        };
        let request = RequestWithdrawal {
            creator: c.creator,
            deposit: self.accounts(i).deposit,
            request,
        };
        self.pay(&[signer], Instruction::RequestWithdrawal(request));
    }

    fn cancel(&mut self) {
        let i = self.rng.index(4);
        let c = self.customers[i];
        let signer = if self.rng.chance(85) {
            c.owner
        } else {
            self.wrong_signer(i)
        };
        let cancel = CancelWithdrawal {
            creator: c.creator,
            deposit: self.accounts(i).deposit,
        };
        self.pay(&[signer], Instruction::CancelWithdrawal(cancel));
    }

    fn complete(&mut self) {
        let i = self.rng.index(4);
        let c = self.customers[i];
        let accounts = self.accounts(i);
        let other = self.accounts((i + 1) % 4);
        let mut complete = CompleteWithdrawal {
            creator: c.creator,
            deposit: accounts.deposit,
            fund: accounts.fund,
            escrow: accounts.escrow,
            destination: self.customer_wallet(i),
            token_program: TOKEN_PROGRAM,
        };
        let mut signer = c.owner;
        match self.rng.below(40) {
            0 => signer = self.wrong_signer(i),
            1 => complete.destination = accounts.fund,
            2 => complete.destination = wallet_of(i, 0xC1, self.mints[(i + 1) % 4]),
            3 => complete.fund = other.fund,
            4 => complete.escrow = other.escrow,
            5 => complete.destination = wallet_of(0, 0xD1, self.mints[i]),
            6 => complete.token_program = key(0xEE, 7),
            // To another deposit's fund, which is a way of funding it.
            7 => complete.destination = other.fund,
            _ => {}
        }
        self.pay(&[signer], Instruction::CompleteWithdrawal(complete));
    }

    /// A customer leaves in good order, with no one interfering: it pays
    /// every claim against it, asks for everything back, waits out the
    /// delay, completes, and sometimes closes the deposit.
    fn wind_down(&mut self) {
        let i = self.rng.index(4);
        let c = self.customers[i];
        let Some(deposit) = self.w.ledger.deposit(&c.creator).copied() else {
            return;
        };
        // The last customer's absurd tickets leave claims no one could
        // pay. That deposit stays locked, which is the rule.
        if deposit.claims > 10_000_000 {
            return;
        }
        if deposit.claims > 0 {
            let wallet = self.customer_wallet(i);
            assert!(self.w.ledger.mint_to(&wallet, deposit.claims));
            let _ = self.submit(Transaction::new(
                &[c.owner],
                vec![TxInstruction::TokenTransfer {
                    from: wallet,
                    to: deposit.fund,
                    amount: deposit.claims,
                }],
            ));
            let owed: Vec<Digest> = self
                .w
                .ledger
                .receipts()
                .iter()
                .filter(|(_, r)| r.creator == c.creator && r.owed > 0)
                .map(|(hash, _)| *hash)
                .collect();
            for hash in owed {
                let settle = self.w.settle_instruction(&hash);
                self.pay(&[], Instruction::SettleClaim(settle));
            }
            assert_eq!(self.w.deposit(&c).claims, 0);
        }
        if deposit.pending.is_none() {
            let request = match self.params().withdrawal_amounts {
                WithdrawalAmounts::Everything => WithdrawalRequest::Everything,
                WithdrawalAmounts::Named => WithdrawalRequest::Named {
                    fund: u64::MAX,
                    escrow: u64::MAX,
                },
            };
            let request = RequestWithdrawal {
                creator: c.creator,
                deposit: deposit.address,
                request,
            };
            self.pay(&[c.owner], Instruction::RequestWithdrawal(request));
        }
        let pending = self.w.deposit(&c).pending.expect("a request is pending");
        let slot = self.w.ledger.slot();
        self.w.advance(pending.unlock_slot.saturating_sub(slot));
        let complete = self.w.complete_instruction(&c, self.customer_wallet(i));
        let completed = self.submit(Transaction::new(
            &[c.owner],
            vec![TxInstruction::Payment(Instruction::CompleteWithdrawal(
                complete,
            ))],
        ));
        assert!(completed.is_ok(), "an orderly withdrawal was refused");
        if self.rng.chance(60) {
            let close = CloseDeposit {
                creator: c.creator,
                deposit: deposit.address,
                rent_to: c.owner,
            };
            self.pay(&[c.owner], Instruction::CloseDeposit(close));
        }
    }

    // -- Tickets ---------------------------------------------------

    fn issue(&mut self) {
        let i = self.rng.index(4);
        let c = self.customers[i];
        let mint = self.mints[i];
        // Mostly to a seller, sometimes to the customer itself.
        let (recipient, payout) = if self.rng.chance(88) {
            let s = self.rng.index(3);
            (self.sellers[s].key, wallet_of(s, 0xD1, mint))
        } else {
            (c.owner, self.customer_wallet(i))
        };
        let fund = self.w.ledger.balance(&self.accounts(i).fund);
        let face_value = match self.rng.below(100) {
            0..75 => self.rng.below(100),
            75..92 => self.rng.below(1_500),
            // Close to what the fund holds, on either side of it.
            92..99 => (fund + self.rng.below(100)).saturating_sub(50),
            // Rarely, and only for the last customer, something absurd.
            _ if i == 3 => self.rng.next(),
            _ => 1,
        };
        let win_prob = match self.rng.below(10) {
            0..6 => u64::MAX,
            6..9 => u64::MAX / 2,
            _ => u64::MAX / 16,
        };
        let slot = self.w.ledger.slot();
        let decay_start = slot + self.rng.below(60);
        let expiry = if self.rng.chance(90) {
            decay_start + self.rng.below(120)
        } else {
            slot + self.rng.below(30)
        };
        let (ticket, rand) =
            self.w
                .ticket(&c, recipient, face_value, win_prob, decay_start, expiry);
        if self.pool.len() >= 48 {
            let drop = self.rng.index(self.pool.len());
            self.pool.swap_remove(drop);
        }
        self.pool.push(Issued {
            ticket,
            rand,
            payout,
        });
    }

    fn remember_spent(&mut self, item: Issued) {
        if self.spent.len() >= 48 {
            let drop = self.rng.index(self.spent.len());
            self.spent.swap_remove(drop);
        }
        self.spent.push(item);
    }

    /// Redeems one ticket from the pool, about one time in four with
    /// something wrong.
    fn redeem(&mut self) {
        if self.pool.is_empty() || self.rng.chance(55) {
            self.issue();
        }
        let at = self.rng.index(self.pool.len());
        let item = self.pool[at];
        let named = self.params().signature_check_location == SignatureCheckLocation::NamedIndex;
        let program = *self.w.ledger.program_id();
        let mut redeem = self
            .w
            .redeem_instruction(&item.ticket, item.rand, item.payout);
        let mut check = check_for(&item.ticket);
        let mut signers = vec![item.ticket.recipient];
        // 0: check then redeem. 1: no check. 2: check after. 3: check,
        // something else, redeem.
        let mut layout = 0;
        let another = self.rng.index(4);
        let other = self.accounts(another);
        if self.rng.chance(25) {
            match self.rng.below(19) {
                0 => signers = vec![self.sellers[self.rng.index(3)].key, item.ticket.creator],
                1 => redeem.fund = other.fund,
                2 => redeem.escrow = other.escrow,
                3 => redeem.payout_account = wallet_of(0, 0xD1, OTHER_MINT),
                4 => redeem.payout_account = redeem.fund,
                5 => check.public_key_source = DataSource::Instruction(0),
                6 => check.program_id = key(0xEE, 9),
                7 => check.signature_count = 2,
                8 => check.public_key = other.creator,
                9 => check.message[self.rng.index(32)] ^= 1,
                10 => layout = 1,
                11 => layout = 2,
                12 => layout = 3,
                13 => {
                    // A better ticket than the one that was signed.
                    redeem.face_value = redeem.face_value.saturating_mul(2).saturating_add(1);
                    redeem.receipt = receipt_address(&program, &redeem.ticket_hash(&program));
                }
                14 => check.signature[self.rng.index(64)] ^= 1,
                15 => redeem.payout_account = wallet_of(self.rng.index(3), 0xD1, MINT),
                16 => redeem.token_program = key(0xEE, 8),
                17 => redeem.rand[0] ^= 1,
                _ => {
                    // A genuine check, of some other ticket.
                    let borrowed = self.pool[self.rng.index(self.pool.len())];
                    check = check_for(&borrowed.ticket);
                }
            }
        }
        let check = TxInstruction::SignatureCheck(check);
        let elsewhere = TxInstruction::Other {
            program_id: key(0xEE, 10),
        };
        // Where the rules have the instruction name its check, it names
        // the place the check would be in the usual layout.
        if named {
            redeem.signature_check_index = Some(0);
        }
        let redeem = TxInstruction::Payment(Instruction::Redeem(redeem));
        let instructions = match layout {
            0 => vec![check, redeem],
            1 => vec![redeem],
            2 => vec![elsewhere, redeem, check],
            _ if named => vec![elsewhere, check, redeem],
            _ => vec![check, elsewhere, redeem],
        };
        let result = self.submit(Transaction::new(&signers, instructions));
        if result.is_ok() {
            self.pool.swap_remove(at);
            self.remember_spent(item);
        } else if self.w.ledger.slot() > item.ticket.expiry {
            self.pool.swap_remove(at);
        }
    }

    /// Redeems again a ticket that has been redeemed. This must fail
    /// every time, whatever has happened to its receipt since.
    fn replay(&mut self) {
        if self.spent.is_empty() {
            return;
        }
        let item = self.spent[self.rng.index(self.spent.len())];
        let mut tx = self.w.redeem_tx(&item.ticket, item.rand, item.payout);
        if self.params().signature_check_location == SignatureCheckLocation::NamedIndex {
            let Some(TxInstruction::Payment(Instruction::Redeem(redeem))) =
                tx.instructions.last_mut()
            else {
                unreachable!("a redeeming transaction ends with a redeem instruction");
            };
            redeem.signature_check_index = Some(0);
        }
        assert!(self.submit(tx).is_err(), "a ticket was redeemed twice");
    }

    /// Redeems several tickets in one transaction. If any fails, all do.
    fn batch(&mut self) {
        while self.pool.len() < 3 {
            self.issue();
        }
        let named = self.params().signature_check_location == SignatureCheckLocation::NamedIndex;
        let count = 2 + self.rng.index(2);
        let mut items = Vec::new();
        let mut signers = Vec::new();
        let mut instructions = Vec::new();
        for _ in 0..count {
            let at = self.rng.index(self.pool.len());
            let item = self.pool.swap_remove(at);
            let mut redeem = self
                .w
                .redeem_instruction(&item.ticket, item.rand, item.payout);
            if named {
                redeem.signature_check_index = Some(instructions.len() as u16);
            }
            instructions.push(TxInstruction::SignatureCheck(check_for(&item.ticket)));
            instructions.push(TxInstruction::Payment(Instruction::Redeem(redeem)));
            signers.push(item.ticket.recipient);
            items.push(item);
        }
        let mut tx = Transaction::new(&signers, instructions);
        if self.rng.chance(15) {
            // Not enough compute for the last of them.
            tx.compute_limit = self.params().compute_units_per_instruction * (count as u64 - 1);
        }
        let result = self.submit(tx);
        for item in items {
            if result.is_ok() {
                self.remember_spent(item);
            } else if self.w.ledger.slot() <= item.ticket.expiry {
                self.pool.push(item);
            }
        }
    }

    // -- Claims and receipts ---------------------------------------

    /// A receipt chosen at random, preferring those for which `wanted`
    /// holds.
    fn some_receipt(
        &mut self,
        wanted: impl Fn(&crate::ledger::Receipt) -> bool,
    ) -> Option<(Digest, crate::ledger::Receipt)> {
        let receipts = self.w.ledger.receipts();
        let preferred: Vec<_> = receipts.iter().filter(|(_, r)| wanted(r)).collect();
        let (hash, receipt) = if !preferred.is_empty() && self.rng.chance(85) {
            preferred[self.rng.index(preferred.len())]
        } else if receipts.is_empty() {
            return None;
        } else {
            receipts.iter().nth(self.rng.index(receipts.len()))?
        };
        Some((*hash, *receipt))
    }

    fn settle(&mut self) {
        let Some((hash, receipt)) = self.some_receipt(|r| r.owed > 0) else {
            return;
        };
        let i = self
            .customers
            .iter()
            .position(|c| c.creator == receipt.creator)
            .expect("every receipt is for one of the customers");
        let accounts = self.accounts(i);
        let other = self.accounts((i + 1) % 4);
        let mut settle = SettleClaim {
            ticket_hash: hash,
            receipt: receipt.address,
            creator: receipt.creator,
            deposit: accounts.deposit,
            fund: accounts.fund,
            payout_account: receipt.payout_account,
            token_program: TOKEN_PROGRAM,
        };
        match self.rng.below(30) {
            0 => settle.payout_account = self.customer_wallet(i),
            1 => settle.fund = other.fund,
            2 => {
                settle.creator = other.creator;
                settle.deposit = other.deposit;
                settle.fund = other.fund;
            }
            3 => settle.fund = accounts.escrow,
            4 => settle.receipt[3] ^= 1,
            _ => {}
        }
        // Anyone may submit it: here, no one signs at all.
        self.pay(&[], Instruction::SettleClaim(settle));
    }

    fn close_receipt(&mut self) {
        let slot = self.w.ledger.slot();
        let Some((hash, receipt)) = self.some_receipt(|r| r.owed == 0 && slot > r.expiry) else {
            return;
        };
        let stranger = self.customers[0].owner;
        let signer = if self.rng.chance(85) {
            receipt.payer
        } else {
            stranger
        };
        let close = CloseReceipt {
            ticket_hash: hash,
            receipt: receipt.address,
            rent_to: if self.rng.chance(95) {
                receipt.payer
            } else {
                stranger
            },
        };
        self.pay(&[signer], Instruction::CloseReceipt(close));
    }

    fn step(&mut self) {
        match self.rng.below(100) {
            0..10 => self.advance(),
            10..15 => self.open(),
            15..25 => self.fund(),
            25..52 => self.redeem(),
            52..55 => self.replay(),
            55..59 => self.batch(),
            59..67 => self.request(),
            67..70 => self.cancel(),
            70..78 => self.complete(),
            78..87 => self.settle(),
            87..94 => self.close_receipt(),
            94..96 => self.close_deposit(),
            96..98 => self.wind_down(),
            _ => self.recycle(),
        }
    }
}

/// Runs one sequence and returns what it did.
fn run(seed: u64, params: Params, steps: u32) -> Stats {
    let mut sim = Sim::new(seed, params);
    for _ in 0..steps {
        sim.step();
    }
    sim.w.check();
    // A run that never reached the interesting cases proves little.
    let accepted = |name: &str| sim.stats.accepted.get(name).copied().unwrap_or(0);
    let mut expected = vec![
        "open",
        "request",
        "complete",
        "redeem",
        "redeem with claim",
        "settle",
        "close receipt",
    ];
    if params.withdrawal_cancel {
        expected.push("cancel");
    }
    if params.deposit_close {
        expected.push("close deposit");
    }
    for name in expected {
        assert!(
            accepted(name) >= 4,
            "seed {seed}: only {} of '{name}' accepted; {:?}",
            accepted(name),
            sim.stats.accepted
        );
    }
    assert!(sim.stats.slashes >= 5 && sim.stats.burned > 0);
    assert!(
        sim.stats.rejected.len() >= 25,
        "seed {seed}: only {} kinds of rejection",
        sim.stats.rejected.len()
    );
    sim.stats
}

/// The parameter settings the sequences run under. Between them they set
/// every open point each way.
fn settings() -> Vec<Params> {
    let quick = Params {
        withdrawal_delay: 40,
        decay_interval: 7,
        ..Params::default()
    };
    vec![
        // The provisional defaults, with delays short enough to cross.
        quick,
        // Each open point the other way.
        Params {
            withdrawal_amounts: WithdrawalAmounts::Everything,
            second_request: SecondRequest::ReplacesAndRestarts,
            payout_destination: PayoutDestination::AnyOfMint,
            receipt_closer: ReceiptCloser::Anyone,
            deposit_close: true,
            ..quick
        },
        Params {
            signature_check_location: SignatureCheckLocation::NamedIndex,
            decay_floor: DecayFloor::AfterHalvings(2),
            withdrawal_cancel: false,
            request_refused_with_claims: true,
            deposit_close: true,
            ..quick
        },
        // No delay and no decay.
        Params {
            withdrawal_delay: 0,
            decay_interval: 0,
            deposit_close: true,
            receipt_closer: ReceiptCloser::Anyone,
            second_request: SecondRequest::ReplacesAndRestarts,
            ..quick
        },
        // A long delay against a fast decay.
        Params {
            withdrawal_delay: 500,
            decay_interval: 1,
            deposit_close: true,
            payout_destination: PayoutDestination::AnyOfMint,
            signature_check_location: SignatureCheckLocation::NamedIndex,
            ..quick
        },
        Params {
            withdrawal_amounts: WithdrawalAmounts::Everything,
            decay_floor: DecayFloor::AfterHalvings(0),
            deposit_close: true,
            ..quick
        },
    ]
}

/// At least 100,000 instructions to the payment program, in several
/// sequences with fixed seeds, with the invariants and the step rules
/// checked after every one.
#[test]
fn randomized_sequences_keep_every_invariant() {
    const STEPS: u32 = 28_000;
    let settings = settings();
    let all: Vec<Stats> = std::thread::scope(|scope| {
        let handles: Vec<_> = settings
            .iter()
            .enumerate()
            .map(|(n, params)| {
                let seed = 0x5EED_0000 + n as u64;
                scope.spawn(move || run(seed, *params, STEPS))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(stats) => stats,
                Err(panic) => std::panic::resume_unwind(panic),
            })
            .collect()
    });

    let mut payment_instructions = 0;
    let mut transactions = 0;
    let mut accepted: BTreeMap<&str, u64> = BTreeMap::new();
    let mut rejected: BTreeMap<String, u64> = BTreeMap::new();
    for stats in all {
        payment_instructions += stats.payment_instructions;
        transactions += stats.transactions;
        for (name, count) in stats.accepted {
            *accepted.entry(name).or_default() += count;
        }
        for (name, count) in stats.rejected {
            *rejected.entry(name).or_default() += count;
        }
    }
    println!("{transactions} transactions, {payment_instructions} payment instructions");
    println!("accepted: {accepted:#?}");
    println!("rejected: {rejected:#?}");
    assert!(
        payment_instructions >= 100_000,
        "only {payment_instructions} instructions were run"
    );
}

/// The same generator under the provisional defaults exactly as they
/// stand, where the withdrawal delay is long.
#[test]
fn a_randomized_sequence_under_the_default_parameters() {
    let mut sim = Sim::new(0x5EED_00FF, Params::default());
    for _ in 0..10_000 {
        sim.step();
    }
    sim.w.check();
    assert!(sim.stats.slashes > 0);
    assert!(sim.stats.accepted.get("complete").copied().unwrap_or(0) > 0);
}
