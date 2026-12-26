//! The program and the reference model, given the same random sequence
//! of operations, must agree after every one: on whether it was accepted,
//! on why it was refused, and on every balance, claim, pending
//! withdrawal, and receipt.
//!
//! The operations are those an honest client can form, used in every
//! order and at every wrong moment: by the wrong key, too early, twice,
//! against an empty fund. Instructions with forged accounts or forged
//! signature checks are not generated here, because the two sides name
//! accounts differently. Those are tested one by one in the other files.

#![allow(clippy::result_large_err)]

use ed25519_dalek::{Signer as _, SigningKey};
use fsp_payment::instruction::PaymentError;
use fsp_payment::state::WITHDRAWAL_DELAY_SLOTS;
use fsp_payment_model as model;
use fsp_payment_model::instruction as mi;
use fsp_payment_tests::{
    DepositAddresses, OpenDeposit, PROGRAM, Redeem, World, cancel_withdrawal, close_receipt,
    complete_withdrawal, receipt_of, request_withdrawal, settle_claim, token_transfer,
};
use fsp_wire::hash::Sha2;
use fsp_wire::ticket::{Ticket, commitment};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;

/// A small deterministic generator, so that a failure can be replayed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

struct Customer {
    creator: SigningKey,
    creator_pair: Keypair,
    owner: Keypair,
    wallet: Address,
    at: DepositAddresses,
}

struct Seller {
    pair: Keypair,
    account: Address,
}

struct Issued {
    ticket: Ticket,
    rand: [u8; 32],
    customer: usize,
    seller: usize,
}

/// The program's refusal of a transaction, by name, or `Other` when the
/// refusal came from elsewhere (the token program, for instance).
fn program_error(e: &TransactionError, instructions: &[Instruction]) -> String {
    const ALL: &[PaymentError] = &[
        PaymentError::NoSignatureCheck,
        PaymentError::NotEd25519Program,
        PaymentError::SignatureCheckForm,
        PaymentError::WrongSigner,
        PaymentError::WrongMessage,
        PaymentError::NotAWinner,
        PaymentError::Expired,
        PaymentError::DepositAddress,
        PaymentError::FundAddress,
        PaymentError::EscrowAddress,
        PaymentError::DepositExists,
        PaymentError::MintNotAllowed,
        PaymentError::TokenProgram,
        PaymentError::NotADeposit,
        PaymentError::MissingCreatorSignature,
        PaymentError::MissingOwnerSignature,
        PaymentError::MissingPayerSignature,
        PaymentError::NothingRequested,
        PaymentError::WithdrawalPending,
        PaymentError::NoWithdrawalPending,
        PaymentError::WithdrawalLocked,
        PaymentError::ClaimsOutstanding,
        PaymentError::DestinationIsDepositAccount,
        PaymentError::SlotOverflow,
        PaymentError::SystemProgram,
        PaymentError::MissingRecipientSignature,
        PaymentError::PayoutAccountIsDepositAccount,
        PaymentError::PayoutAccountOwner,
        PaymentError::PayoutAccountMint,
        PaymentError::ReceiptAddress,
        PaymentError::AlreadyRedeemed,
        PaymentError::ClaimsOverflow,
        PaymentError::NotAReceipt,
        PaymentError::ReceiptDeposit,
        PaymentError::NothingOwed,
        PaymentError::PayoutAccountMismatch,
        PaymentError::FundEmpty,
        PaymentError::ReceiptNotExpired,
        PaymentError::ReceiptOwed,
        PaymentError::MintAddress,
        PaymentError::WrongDeposit,
    ];
    match e {
        // Other programs number their errors too. A code means what this
        // program means by it only if this program's instruction failed.
        TransactionError::InstructionError(index, InstructionError::Custom(code))
            if instructions[*index as usize].program_id == PROGRAM =>
        {
            ALL.iter()
                .find(|v| **v as u32 == *code)
                .map_or_else(|| "Other".into(), |v| format!("{v:?}"))
        }
        _ => "Other".into(),
    }
}

/// The model's refusal, under the name the program gives the same rule.
fn model_error(e: &model::Error) -> String {
    use model::Error as E;
    match e {
        // An account that holds no record is, to the program, an account
        // that is not a record.
        E::DepositNotFound => "NotADeposit".into(),
        E::ReceiptNotFound => "NotAReceipt".into(),
        // The program has one account for the receipt's payer, who must
        // both be the one recorded and sign. The model names the two
        // conditions apart.
        E::RentDestination => "MissingPayerSignature".into(),
        // Rules of the token program, not of this one.
        E::TokenAccountNotFound
        | E::TokenMintMismatch
        | E::MissingTokenOwnerSignature
        | E::ProgramControlledAccount
        | E::InsufficientTokens => "Other".into(),
        other => format!("{other:?}"),
    }
}

struct Pair {
    w: World,
    ledger: model::Ledger,
    mint: Address,
    initial_supply: u64,
    customers: Vec<Customer>,
    sellers: Vec<Seller>,
    issued: Vec<Issued>,
    rng: Rng,
    accepted: [u32; 9],
    refusals: std::collections::BTreeSet<String>,
}

const PROGRAM_KEY: [u8; 32] = [0xF5; 32];

impl Pair {
    fn new(seed: u64) -> Self {
        assert_eq!(PROGRAM.to_bytes(), PROGRAM_KEY);
        let mut w = World::new();
        let mut ledger = model::Ledger::new(PROGRAM_KEY, model::Params::default());
        ledger.advance_slots(w.slot());
        let mint = w.add_mint();
        assert!(ledger.create_mint(mint.to_bytes(), mi::TOKEN_PROGRAM));
        let initial_supply = w.supply(&mint);
        let payer = w.recipient.pubkey().to_bytes();
        ledger.airdrop(payer, u64::MAX / 2);

        let mut customers = Vec::new();
        for i in 0..3u8 {
            let creator = SigningKey::from_bytes(&[0xC0 + i; 32]);
            let creator_pair = Keypair::new_from_array(creator.to_bytes());
            let owner = Keypair::new_from_array([0xD0 + i; 32]);
            let wallet = w.add_token_account(&mint, &owner.pubkey(), 20_000);
            assert!(ledger.create_token_account(
                wallet.to_bytes(),
                owner.pubkey().to_bytes(),
                mint.to_bytes()
            ));
            assert!(ledger.mint_to(&wallet.to_bytes(), 20_000));
            let at = DepositAddresses::of(&creator_pair.pubkey());
            customers.push(Customer {
                creator,
                creator_pair,
                owner,
                wallet,
                at,
            });
        }
        let mut sellers = Vec::new();
        for i in 0..2u8 {
            let pair = Keypair::new_from_array([0xE0 + i; 32]);
            w.svm.airdrop(&pair.pubkey(), 100_000_000_000).unwrap();
            ledger.airdrop(pair.pubkey().to_bytes(), u64::MAX / 4);
            let account = w.add_token_account(&mint, &pair.pubkey(), 0);
            assert!(ledger.create_token_account(
                account.to_bytes(),
                pair.pubkey().to_bytes(),
                mint.to_bytes()
            ));
            sellers.push(Seller { pair, account });
        }
        Self {
            w,
            ledger,
            mint,
            initial_supply,
            customers,
            sellers,
            issued: Vec::new(),
            rng: Rng(seed),
            accepted: [0; 9],
            refusals: Default::default(),
        }
    }

    /// The model's addresses for a customer's deposit.
    fn model_at(&self, c: usize) -> (mi::Key, mi::Key, mi::Key) {
        let creator = self.customers[c].creator_pair.pubkey().to_bytes();
        let deposit = mi::deposit_address(&PROGRAM_KEY, &creator);
        (
            deposit,
            mi::fund_address(&PROGRAM_KEY, &deposit),
            mi::escrow_address(&PROGRAM_KEY, &deposit),
        )
    }

    /// Runs one operation on both sides and compares the verdicts.
    fn run(
        &mut self,
        kind: usize,
        what: &str,
        instructions: &[Instruction],
        signers: &[&Keypair],
        tx: model::Transaction,
    ) {
        let on_chain = self.w.send_signed(instructions, signers);
        let in_model = self.ledger.execute(&tx, &model::AssumeValid);
        match (&on_chain, &in_model) {
            (Ok(_), Ok(_)) => self.accepted[kind] += 1,
            (Err(chain), Err(modeled)) => {
                let (chain, modeled) = (
                    program_error(&chain.err, instructions),
                    model_error(&modeled.error),
                );
                assert_eq!(chain, modeled, "{what}: refused for different reasons");
                self.refusals.insert(chain);
            }
            (Ok(_), Err(modeled)) => {
                panic!("{what}: the program accepted what the model refuses: {modeled:?}")
            }
            (Err(chain), Ok(_)) => panic!(
                "{what}: the program refused what the model accepts: {:?} {:?}",
                chain.err, chain.meta.logs
            ),
        }
    }

    fn step(&mut self) {
        let c = self.rng.below(self.customers.len() as u64) as usize;
        let s = self.rng.below(self.sellers.len() as u64) as usize;
        let payer = self.w.recipient.pubkey();
        let creator_key = self.customers[c].creator_pair.pubkey();
        let owner_key = self.customers[c].owner.pubkey();
        let at = self.customers[c].at;
        let wallet = self.customers[c].wallet;
        let (m_deposit, m_fund, m_escrow) = self.model_at(c);
        let creator_pair = self.customers[c].creator_pair.insecure_clone();
        let owner_pair = self.customers[c].owner.insecure_clone();
        // Sometimes the ticket key tries what only the owner key may do.
        let wrong_key = self.rng.chance(10);
        let (acting, acting_pair) = if wrong_key {
            (creator_key, creator_pair.insecure_clone())
        } else {
            (owner_key, owner_pair.insecure_clone())
        };
        let opened = self
            .w
            .svm
            .get_account(&at.deposit)
            .is_some_and(|a| a.owner == PROGRAM);
        let payment = |i: mi::Instruction| mi::TxInstruction::Payment(i);

        match self.rng.below(100) {
            0..8 => {
                let open = OpenDeposit::new(&payer, &creator_key, &owner_key, &self.mint);
                let m = mi::OpenDeposit::new(
                    &PROGRAM_KEY,
                    creator_key.to_bytes(),
                    owner_key.to_bytes(),
                    self.mint.to_bytes(),
                    payer.to_bytes(),
                );
                let tx = model::Transaction::new(
                    &[
                        payer.to_bytes(),
                        creator_key.to_bytes(),
                        owner_key.to_bytes(),
                    ],
                    vec![payment(mi::Instruction::OpenDeposit(m))],
                );
                self.run(
                    0,
                    "open",
                    &[open.instruction()],
                    &[&creator_pair, &owner_pair],
                    tx,
                );
            }
            8..22 => {
                let to_escrow = self.rng.chance(35);
                let amount = self.rng.below(2_500);
                let (to, m_to) = if to_escrow {
                    (at.escrow, m_escrow)
                } else {
                    (at.fund, m_fund)
                };
                let tx = model::Transaction::new(
                    &[payer.to_bytes(), owner_key.to_bytes()],
                    vec![mi::TxInstruction::TokenTransfer {
                        from: wallet.to_bytes(),
                        to: m_to,
                        amount,
                    }],
                );
                let ix = token_transfer(&wallet, &to, &owner_key, amount);
                self.run(1, "fund", &[ix], &[&owner_pair], tx);
            }
            22..30 => {
                let fund = self.rng.below(3) * self.rng.below(700);
                let escrow = self.rng.below(3) * self.rng.below(700);
                let tx = model::Transaction::new(
                    &[payer.to_bytes(), acting.to_bytes()],
                    vec![payment(mi::Instruction::RequestWithdrawal(
                        mi::RequestWithdrawal {
                            creator: creator_key.to_bytes(),
                            deposit: m_deposit,
                            request: mi::WithdrawalRequest::Named { fund, escrow },
                        },
                    ))],
                );
                let ix = request_withdrawal(&acting, &at.deposit, fund, escrow);
                self.run(2, "request", &[ix], &[&acting_pair], tx);
            }
            30..32 => {
                let tx = model::Transaction::new(
                    &[payer.to_bytes(), acting.to_bytes()],
                    vec![payment(mi::Instruction::CancelWithdrawal(
                        mi::CancelWithdrawal {
                            creator: creator_key.to_bytes(),
                            deposit: m_deposit,
                        },
                    ))],
                );
                let ix = cancel_withdrawal(&acting, &at.deposit);
                self.run(3, "cancel", &[ix], &[&acting_pair], tx);
            }
            32..44 => {
                let tx = model::Transaction::new(
                    &[payer.to_bytes(), acting.to_bytes()],
                    vec![payment(mi::Instruction::CompleteWithdrawal(
                        mi::CompleteWithdrawal {
                            creator: creator_key.to_bytes(),
                            deposit: m_deposit,
                            fund: m_fund,
                            escrow: m_escrow,
                            destination: wallet.to_bytes(),
                            token_program: mi::TOKEN_PROGRAM,
                        },
                    ))],
                );
                let ix = complete_withdrawal(&acting, &at, &wallet);
                self.run(4, "complete", &[ix], &[&acting_pair], tx);
            }
            44..72 => {
                // A new ticket, or an old one presented again.
                let replay = !self.issued.is_empty() && self.rng.chance(20);
                let index = if replay {
                    self.rng.below(self.issued.len() as u64) as usize
                } else {
                    let slot = self.w.slot();
                    let decay_start = if self.rng.chance(30) {
                        slot.saturating_sub(self.rng.below(40_000))
                    } else {
                        slot + self.rng.below(30_000)
                    };
                    // Often a face value at the edge of what the fund holds,
                    // where being paid in full and being slashed meet.
                    let face_value = if self.rng.chance(20) && opened {
                        (self.w.tokens(&at.fund) + self.rng.below(3)).saturating_sub(1)
                    } else {
                        1 + self.rng.below(1_200)
                    };
                    let rand = self.rng.next().to_le_bytes().repeat(4).try_into().unwrap();
                    let mut ticket = Ticket {
                        program: PROGRAM_KEY,
                        creator: creator_key.to_bytes(),
                        recipient: self.sellers[s].pair.pubkey().to_bytes(),
                        rand_hash: commitment::<Sha2>(&rand),
                        nonce: self.rng.next().to_le_bytes().repeat(4).try_into().unwrap(),
                        face_value,
                        win_prob: if self.rng.chance(85) {
                            u64::MAX
                        } else {
                            self.rng.next() >> 8
                        },
                        decay_start,
                        expiry: decay_start
                            .max(slot)
                            .saturating_sub(self.rng.below(3) / 2 * 5)
                            + self.rng.below(60_000),
                        creator_sig: [0; 64],
                    };
                    ticket.creator_sig = self.customers[c]
                        .creator
                        .sign(&ticket.hash::<Sha2>())
                        .to_bytes();
                    self.issued.push(Issued {
                        ticket,
                        rand,
                        customer: c,
                        seller: s,
                    });
                    self.issued.len() - 1
                };
                let (ticket, rand, seller) = {
                    let i = &self.issued[index];
                    (i.ticket, i.rand, i.seller)
                };
                let seller_pair = self.sellers[seller].pair.insecure_clone();
                let account = self.sellers[seller].account;
                let redeem = Redeem::new(&ticket, rand, &self.mint, &account);
                let m = mi::Redeem::new(&PROGRAM_KEY, &ticket, rand, account.to_bytes());
                let hash = ticket.hash::<Sha2>();
                let tx = model::Transaction::new(
                    &[payer.to_bytes(), seller_pair.pubkey().to_bytes()],
                    vec![
                        mi::TxInstruction::SignatureCheck(mi::SignatureCheck::canonical(
                            ticket.creator,
                            &hash,
                            ticket.creator_sig,
                        )),
                        payment(mi::Instruction::Redeem(m)),
                    ],
                );
                self.run(5, "redeem", &redeem.with_check(), &[&seller_pair], tx);
            }
            72..82 if !self.issued.is_empty() => {
                let i = &self.issued[self.rng.below(self.issued.len() as u64) as usize];
                let hash = i.ticket.hash::<Sha2>();
                let customer = i.customer;
                let account = self.sellers[i.seller].account;
                let receipt = receipt_of(&i.ticket);
                let (m_deposit, m_fund, _) = self.model_at(customer);
                let tx = model::Transaction::new(
                    &[payer.to_bytes()],
                    vec![payment(mi::Instruction::SettleClaim(mi::SettleClaim {
                        ticket_hash: hash,
                        receipt: mi::receipt_address(&PROGRAM_KEY, &hash),
                        creator: i.ticket.creator,
                        deposit: m_deposit,
                        fund: m_fund,
                        payout_account: account.to_bytes(),
                        token_program: mi::TOKEN_PROGRAM,
                    }))],
                );
                let ix = settle_claim(&receipt, &self.customers[customer].at, &account);
                self.run(6, "settle", &[ix], &[], tx);
            }
            82..90 if !self.issued.is_empty() => {
                let i = &self.issued[self.rng.below(self.issued.len() as u64) as usize];
                let hash = i.ticket.hash::<Sha2>();
                let receipt = receipt_of(&i.ticket);
                // Usually the seller who redeemed it, sometimes the other.
                let closer = if self.rng.chance(85) {
                    i.seller
                } else {
                    1 - i.seller
                };
                let closer_pair = self.sellers[closer].pair.insecure_clone();
                let tx = model::Transaction::new(
                    &[payer.to_bytes(), closer_pair.pubkey().to_bytes()],
                    vec![payment(mi::Instruction::CloseReceipt(mi::CloseReceipt {
                        ticket_hash: hash,
                        receipt: mi::receipt_address(&PROGRAM_KEY, &hash),
                        rent_to: closer_pair.pubkey().to_bytes(),
                    }))],
                );
                let ix = close_receipt(&closer_pair.pubkey(), &receipt);
                self.run(7, "close", &[ix], &[&closer_pair], tx);
            }
            _ => {
                let slots = if self.rng.chance(25) {
                    WITHDRAWAL_DELAY_SLOTS
                } else {
                    1 + self.rng.below(12_000)
                };
                self.ledger.advance_slots(slots);
                self.w.svm.warp_to_slot(self.w.slot() + slots);
                self.accepted[8] += 1;
            }
        }
    }

    /// Everything the two sides both keep must be equal.
    fn compare(&self, step: usize) {
        assert_eq!(self.w.slot(), self.ledger.slot(), "step {step}: slot");
        assert_eq!(
            self.initial_supply - self.w.supply(&self.mint),
            self.ledger.burned(&self.mint.to_bytes()),
            "step {step}: burned"
        );
        for (c, customer) in self.customers.iter().enumerate() {
            assert_eq!(
                self.w.tokens(&customer.wallet),
                self.ledger.balance(&customer.wallet.to_bytes()),
                "step {step}: wallet {c}"
            );
            let (_, m_fund, m_escrow) = self.model_at(c);
            let modeled = self
                .ledger
                .deposit(&customer.creator_pair.pubkey().to_bytes());
            let opened = self
                .w
                .svm
                .get_account(&customer.at.deposit)
                .is_some_and(|a| a.owner == PROGRAM);
            assert_eq!(opened, modeled.is_some(), "step {step}: deposit {c} exists");
            let Some(modeled) = modeled else { continue };
            let record = self.w.deposit(&customer.at.deposit);
            assert_eq!(record.claims, modeled.claims, "step {step}: claims {c}");
            let pending = modeled.pending.map(|p| match p.request {
                mi::WithdrawalRequest::Named { fund, escrow } => (fund, escrow, p.unlock_slot),
                mi::WithdrawalRequest::Everything => panic!("not requested here"),
            });
            assert_eq!(
                record.pending.map(|p| (p.fund, p.escrow, p.unlock_slot)),
                pending,
                "step {step}: pending {c}"
            );
            assert_eq!(
                (
                    self.w.tokens(&customer.at.fund),
                    self.w.tokens(&customer.at.escrow)
                ),
                (self.ledger.balance(&m_fund), self.ledger.balance(&m_escrow)),
                "step {step}: fund and escrow {c}"
            );
        }
        for (s, seller) in self.sellers.iter().enumerate() {
            assert_eq!(
                self.w.tokens(&seller.account),
                self.ledger.balance(&seller.account.to_bytes()),
                "step {step}: seller {s}"
            );
        }
        for (t, issued) in self.issued.iter().enumerate() {
            let on_chain = self
                .w
                .svm
                .get_account(&receipt_of(&issued.ticket))
                .filter(|a| a.owner == PROGRAM)
                .map(|_| self.w.receipt(&receipt_of(&issued.ticket)).owed);
            let modeled = self
                .ledger
                .receipt(&issued.ticket.hash::<Sha2>())
                .map(|r| r.owed);
            assert_eq!(on_chain, modeled, "step {step}: receipt of ticket {t}");
        }
    }
}

#[test]
fn the_program_and_the_model_agree_step_by_step() {
    let mut accepted = [0u32; 9];
    let mut refusals = std::collections::BTreeSet::new();
    for seed in [
        0x9E37_79B9_7F4A_7C15u64,
        0xD1B5_4A32_D192_ED03,
        0x2545_F491_4F6C_DD1D,
    ] {
        let mut pair = Pair::new(seed);
        for step in 0..1_500 {
            pair.step();
            pair.compare(step);
            if let Err(violation) = model::check_invariants(&pair.ledger) {
                panic!("step {step}: {violation:?}");
            }
        }
        for (total, n) in accepted.iter_mut().zip(pair.accepted) {
            *total += n;
        }
        refusals.extend(pair.refusals);
    }
    println!(
        "accepted: open {} fund {} request {} cancel {} complete {} redeem {} settle {} close {}; \
         time moved {} times",
        accepted[0],
        accepted[1],
        accepted[2],
        accepted[3],
        accepted[4],
        accepted[5],
        accepted[6],
        accepted[7],
        accepted[8]
    );
    println!("refused, with both sides agreeing why: {refusals:?}");
    // The sequence must actually have exercised every operation.
    assert!(accepted.iter().all(|n| *n > 0), "{accepted:?}");
    assert!(refusals.len() >= 12, "{refusals:?}");
}
