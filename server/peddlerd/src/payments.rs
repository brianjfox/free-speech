//! Being paid: seeing customers' deposits on Solana, and redeeming the
//! tickets that win.
//!
//! The server's loop must not wait on a Solana node, so one thread here
//! does the waiting. It follows the slot, keeps what it knows of each
//! customer's deposit fresh, and redeems winners. The loop reads what
//! the thread has learned. The one exception is the first ticket from a
//! customer the server has not seen: the loop reads that deposit itself,
//! because a ticket cannot be accepted before its backing is known.
//!
//! A winning ticket is written to the state directory before anything
//! else is done with it and removed once its redemption is confirmed, so
//! that a server that stops with winners in hand redeems them when it
//! next starts.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fsp_chain::build::{self, TOKEN_PROGRAM};
use fsp_chain::deposit::{self, DepositState};
use fsp_chain::rpc::{Error, Rpc};
use fsp_chain::{Address, Keypair, Signer};
use fsp_seller::DepositView;
use fsp_wire::hash::Sha2;
use fsp_wire::ticket::{TICKET_LEN, Ticket};

/// How a server that charges is to charge.
#[derive(Debug, Clone)]
pub struct PaymentOptions {
    /// The Solana node to use.
    pub rpc: String,
    /// The payment program.
    pub program: Address,
    /// The token.
    pub mint: Address,
    /// The price of a gibibyte, in the token's base units.
    pub price: u64,
    /// The least penalty escrow a customer's deposit must hold.
    pub min_escrow: u64,
    /// The least chance of winning a ticket may have, as a fraction of
    /// 2^64.
    pub win_prob_min: u64,
    /// How many cells a route may be carried beyond what it has paid for.
    pub credit_limit: u32,
    /// A ticket must leave this many slots before its value starts to
    /// fall, in which the server expects to have redeemed it.
    pub min_slots_to_decay: u64,
    /// A ticket must leave this many slots before it expires.
    pub min_slots_to_expiry: u64,
    /// How often receipts are looked over, to collect what is owed on
    /// them and to close the expired ones.
    pub receipts_every: Duration,
}

impl PaymentOptions {
    /// The defaults for everything but the node, the program, the token,
    /// and the price: no escrow asked for, tickets that win at least one
    /// time in a thousand, and four mebibytes of credit.
    pub fn new(rpc: String, program: Address, mint: Address, price: u64) -> Self {
        Self {
            rpc,
            program,
            mint,
            price,
            min_escrow: 0,
            win_prob_min: u64::MAX / 1_000,
            credit_limit: 4_096,
            min_slots_to_decay: MIN_SLOTS_TO_DECAY,
            min_slots_to_expiry: MIN_SLOTS_TO_EXPIRY,
            receipts_every: Duration::from_secs(300),
        }
    }
}

/// The default for [`PaymentOptions::min_slots_to_decay`]: about ten
/// minutes.
pub const MIN_SLOTS_TO_DECAY: u64 = 1_500;
/// The default for [`PaymentOptions::min_slots_to_expiry`]: about an
/// hour.
pub const MIN_SLOTS_TO_EXPIRY: u64 = 9_000;

/// What the server knows of a deposit is used for this long before it is
/// read again.
const FRESH_FOR: Duration = Duration::from_secs(5);
/// How often the slot is read.
const SLOT_EVERY: Duration = Duration::from_secs(2);
/// How long to wait before trying a winner again after the node could
/// not be reached.
const RETRY_AFTER: Duration = Duration::from_secs(10);

/// Counts of what has happened to winning tickets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Figures {
    /// Winners waiting to be redeemed.
    pub waiting: u64,
    /// Winners redeemed since the server started.
    pub redeemed: u64,
    /// Winners the payment program refused.
    pub refused: u64,
    /// What the payout account held when last read.
    pub balance: u64,
    /// Receipts closed, and their storage deposits recovered.
    pub receipts_closed: u64,
    /// Receipts still open.
    pub receipts_open: u64,
    /// What customers' deposits still owe on those receipts.
    pub owed: u64,
}

struct Known {
    state: Option<DepositState>,
    read: Instant,
    asked: bool,
}

struct Shared {
    slot: AtomicU64,
    deposits: Mutex<HashMap<[u8; 32], Known>>,
    figures: Mutex<Figures>,
}

enum Job {
    Refresh([u8; 32]),
    Redeem(PathBuf),
}

/// The server's connection to its income.
pub struct Payments {
    shared: Arc<Shared>,
    jobs: Sender<Job>,
    options: PaymentOptions,
    recipient: Address,
    payout: Address,
    winners: PathBuf,
}

/// The seller core's view of deposits.
struct View {
    shared: Arc<Shared>,
    jobs: Sender<Job>,
    rpc: Rpc,
    options: PaymentOptions,
}

impl DepositView for View {
    fn backs(&self, program: &[u8; 32], creator: &[u8; 32], face_value: u64) -> bool {
        if *program != self.options.program.to_bytes() {
            return false;
        }
        let mut deposits = self.shared.deposits.lock().expect("not poisoned");
        let state = match deposits.get_mut(creator) {
            Some(known) => {
                if known.read.elapsed() > FRESH_FOR && !known.asked {
                    known.asked = true;
                    let _ = self.jobs.send(Job::Refresh(*creator));
                }
                known.state
            }
            None => {
                // A customer not seen before. A node that cannot be
                // reached backs nothing, and is asked again next time.
                let Ok(state) = deposit::read(&self.rpc, &self.options.program, creator) else {
                    return false;
                };
                deposits.insert(
                    *creator,
                    Known {
                        state,
                        read: Instant::now(),
                        asked: false,
                    },
                );
                state
            }
        };
        // The latest the ticket is expected to be redeemed: before its
        // value starts to fall.
        let redeem_by = self.shared.slot.load(Ordering::Relaxed) + self.options.min_slots_to_decay;
        state.is_some_and(|state| {
            state.backs(
                &self.options.mint.to_bytes(),
                face_value,
                self.options.min_escrow,
                redeem_by,
            )
        })
    }
}

/// The key tickets are made out to, which also pays the fees of
/// redeeming them. Made on first use and kept in the state directory.
pub fn recipient_secret(state: &crate::state::State) -> std::io::Result<[u8; 32]> {
    crate::state::load_or_create::<32>(&state.dir().join("recipient.key"))
}

/// The address of that key.
pub fn recipient(state: &crate::state::State) -> std::io::Result<Address> {
    Ok(Keypair::new_from_array(recipient_secret(state)?).pubkey())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Payments {
    /// Connects to the node, makes sure there is an account to be paid
    /// into, and starts the thread. `dir` is the server's state
    /// directory, and `secret` the key tickets are made out to, which
    /// also pays the fees of redeeming them.
    pub fn start(options: PaymentOptions, dir: &Path, secret: [u8; 32]) -> Result<Self, String> {
        let rpc = Rpc::new(&options.rpc);
        let slot = rpc.slot().map_err(|e| e.to_string())?;
        let key = Keypair::new_from_array(secret);
        let recipient = key.pubkey();
        match rpc.account(&options.mint).map_err(|e| e.to_string())? {
            Some(mint) if mint.owner == TOKEN_PROGRAM => {}
            _ => return Err(format!("{} is not a token", options.mint)),
        }
        if rpc
            .account(&options.program)
            .map_err(|e| e.to_string())?
            .is_none()
        {
            return Err(format!("there is no program at {}", options.program));
        }
        let payout = build::associated_token_account(&recipient, &options.mint);
        if rpc.tokens(&payout).map_err(|e| e.to_string())?.is_none() {
            let create =
                build::create_associated_token_account(&recipient, &recipient, &options.mint);
            rpc.run(&[create], &[&key]).map_err(|e| {
                format!(
                    "could not make the account to be paid into ({e}). The server's own \
                     address, {recipient}, needs SOL to pay for it and for redeeming tickets"
                )
            })?;
        }
        let winners = dir.join("winners");
        for sub in ["refused", "receipts"] {
            std::fs::create_dir_all(winners.join(sub)).map_err(|e| e.to_string())?;
        }

        let shared = Arc::new(Shared {
            slot: AtomicU64::new(slot),
            deposits: Mutex::new(HashMap::new()),
            figures: Mutex::new(Figures::default()),
        });
        let (jobs, inbox) = channel();
        // Winners left from the last run.
        if let Ok(entries) = std::fs::read_dir(&winners) {
            for entry in entries.flatten() {
                if entry.path().is_file() {
                    shared.figures.lock().expect("not poisoned").waiting += 1;
                    let _ = jobs.send(Job::Redeem(entry.path()));
                }
            }
        }
        let worker = Worker {
            rpc,
            key,
            payout,
            options: options.clone(),
            shared: shared.clone(),
            refused: winners.join("refused"),
            receipts: winners.join("receipts"),
        };
        std::thread::Builder::new()
            .name("payments".into())
            .spawn(move || worker.run(&inbox))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            shared,
            jobs,
            options,
            recipient,
            payout,
            winners,
        })
    }

    /// The view of deposits to give the seller core.
    pub fn view(&self) -> Box<dyn DepositView> {
        Box::new(View {
            shared: self.shared.clone(),
            jobs: self.jobs.clone(),
            rpc: Rpc::new(&self.options.rpc),
            options: self.options.clone(),
        })
    }

    /// The slot, as last read.
    pub fn slot(&self) -> u64 {
        self.shared.slot.load(Ordering::Relaxed)
    }

    /// The key tickets are to be made out to.
    pub fn recipient(&self) -> Address {
        self.recipient
    }

    /// The token account winnings are paid into.
    pub fn payout(&self) -> Address {
        self.payout
    }

    /// The terms.
    pub fn options(&self) -> &PaymentOptions {
        &self.options
    }

    /// What has happened to winning tickets.
    pub fn figures(&self) -> Figures {
        *self.shared.figures.lock().expect("not poisoned")
    }

    /// Takes a winning ticket: keeps it on disk, and has it redeemed.
    pub fn won(&self, ticket: &Ticket, rand: [u8; 32]) {
        let path = self.winners.join(hex(&ticket.hash::<Sha2>()));
        let mut bytes = ticket.encode().to_vec();
        bytes.extend_from_slice(&rand);
        // A winner that cannot be written is still redeemed if the
        // server lives long enough, from the copy the thread reads now.
        if std::fs::write(&path, &bytes).is_ok() {
            self.shared.figures.lock().expect("not poisoned").waiting += 1;
            let _ = self.jobs.send(Job::Redeem(path));
        }
    }
}

struct Worker {
    rpc: Rpc,
    key: Keypair,
    payout: Address,
    options: PaymentOptions,
    shared: Arc<Shared>,
    refused: PathBuf,
    /// Redeemed tickets whose receipts are still open.
    receipts: PathBuf,
}

/// What became of an attempt to redeem.
enum Outcome {
    Redeemed,
    Refused,
    Later,
}

impl Worker {
    fn run(self, inbox: &Receiver<Job>) {
        let mut later: Vec<(Instant, PathBuf)> = Vec::new();
        let mut slot_read = Instant::now();
        // Soon after starting, for receipts left from the last run.
        let mut receipts_read = Instant::now() - self.options.receipts_every + SLOT_EVERY;
        loop {
            match inbox.recv_timeout(Duration::from_millis(500)) {
                Ok(Job::Refresh(creator)) => self.refresh(&creator),
                Ok(Job::Redeem(path)) => self.attempt(path, &mut later),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                // The server is gone.
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            }
            if slot_read.elapsed() >= SLOT_EVERY {
                slot_read = Instant::now();
                if let Ok(slot) = self.rpc.slot() {
                    self.shared.slot.store(slot, Ordering::Relaxed);
                }
            }
            if receipts_read.elapsed() >= self.options.receipts_every {
                receipts_read = Instant::now();
                self.tend_receipts();
            }
            let now = Instant::now();
            let due: Vec<PathBuf> = later
                .extract_if(.., |(at, _)| *at <= now)
                .map(|(_, path)| path)
                .collect();
            for path in due {
                self.attempt(path, &mut later);
            }
        }
    }

    fn refresh(&self, creator: &[u8; 32]) {
        let read = deposit::read(&self.rpc, &self.options.program, creator);
        let mut deposits = self.shared.deposits.lock().expect("not poisoned");
        if let Some(known) = deposits.get_mut(creator) {
            known.asked = false;
            // If the node could not be reached, what was known stands
            // until it can.
            if let Ok(state) = read {
                known.state = state;
                known.read = Instant::now();
            }
        }
    }

    fn attempt(&self, path: PathBuf, later: &mut Vec<(Instant, PathBuf)>) {
        let outcome = self.redeem(&path);
        let mut figures = self.shared.figures.lock().expect("not poisoned");
        match outcome {
            Outcome::Redeemed => {
                // Kept until its receipt is closed.
                match path.file_name() {
                    Some(name) => {
                        let _ = std::fs::rename(&path, self.receipts.join(name));
                    }
                    None => {
                        let _ = std::fs::remove_file(&path);
                    }
                }
                figures.waiting = figures.waiting.saturating_sub(1);
                figures.redeemed += 1;
                drop(figures);
                if let Ok(Some(balance)) = self.rpc.tokens(&self.payout) {
                    self.shared.figures.lock().expect("not poisoned").balance = balance;
                }
            }
            Outcome::Refused => {
                // Kept, for whoever wants to know why.
                if let Some(name) = path.file_name() {
                    let _ = std::fs::rename(&path, self.refused.join(name));
                }
                figures.waiting = figures.waiting.saturating_sub(1);
                figures.refused += 1;
            }
            Outcome::Later => later.push((Instant::now() + RETRY_AFTER, path)),
        }
    }

    /// Looks over the receipts of redeemed tickets. Where a deposit
    /// could not pay a winner in full, tries to collect the rest, which
    /// succeeds once the customer has refilled the fund. Where a ticket
    /// has expired and nothing is owed, closes the receipt, which
    /// returns the SOL that has kept it on the chain.
    fn tend_receipts(&self) {
        let Ok(entries) = std::fs::read_dir(&self.receipts) else {
            return;
        };
        let held: Vec<(PathBuf, Ticket)> = entries
            .flatten()
            .filter_map(|entry| {
                let ticket = Self::read_winner(&entry.path())?.0;
                Some((entry.path(), ticket))
            })
            .collect();
        let tickets: Vec<Ticket> = held.iter().map(|(_, ticket)| *ticket).collect();
        let Ok(receipts) = deposit::receipts(&self.rpc, &tickets) else {
            return;
        };
        let slot = self.shared.slot.load(Ordering::Relaxed);
        let (mut open, mut owed, mut closed) = (0, 0, 0);
        for ((path, ticket), receipt) in held.iter().zip(receipts) {
            let Some(receipt) = receipt else {
                // Closed already, by an attempt whose answer was lost.
                let _ = std::fs::remove_file(path);
                continue;
            };
            let address = build::receipt_of(ticket);
            let instruction = if receipt.owed > 0 {
                build::settle_claim(
                    &self.options.program,
                    &address,
                    &build::DepositAddresses::of(&self.options.program, &ticket.creator),
                    &self.payout,
                )
            } else if slot > ticket.expiry {
                build::close_receipt(&self.options.program, &self.key.pubkey(), &address)
            } else {
                open += 1;
                continue;
            };
            // As with redemption, nothing is sent that would be refused.
            let done = self
                .rpc
                .transaction(&[instruction], &[&self.key])
                .ok()
                .filter(|t| {
                    self.rpc
                        .simulate(t)
                        .is_ok_and(|trial| trial.error.is_none())
                })
                .is_some_and(|t| {
                    self.rpc
                        .send(&t)
                        .and_then(|signature| self.rpc.confirm(&signature, Duration::from_secs(60)))
                        .is_ok()
                });
            if receipt.owed > 0 {
                // Whatever was collected, the receipt stays for the next
                // look, which reads what is still owed.
                open += 1;
                owed += receipt.owed;
            } else if done {
                let _ = std::fs::remove_file(path);
                closed += 1;
            } else {
                open += 1;
            }
        }
        let balance = self.rpc.tokens(&self.payout).ok().flatten();
        let mut figures = self.shared.figures.lock().expect("not poisoned");
        figures.receipts_open = open;
        figures.owed = owed;
        figures.receipts_closed += closed;
        if let Some(balance) = balance {
            figures.balance = balance;
        }
    }

    /// A winning ticket and its random value, as kept on disk.
    fn read_winner(path: &Path) -> Option<(Ticket, [u8; 32])> {
        let bytes = std::fs::read(path).ok()?;
        Some((
            Ticket::decode(bytes.first_chunk::<TICKET_LEN>()?),
            <[u8; 32]>::try_from(bytes.get(TICKET_LEN..)?).ok()?,
        ))
    }

    fn redeem(&self, path: &Path) -> Outcome {
        let Some((ticket, rand)) = Self::read_winner(path) else {
            return Outcome::Refused;
        };
        let instructions = build::redeem(&ticket, rand, &self.options.mint, &self.payout);
        // Run it first without sending: a redemption the program would
        // refuse must not cost a fee.
        let transaction = match self.rpc.transaction(&instructions, &[&self.key]) {
            Ok(transaction) => transaction,
            Err(_) => return Outcome::Later,
        };
        match self.rpc.simulate(&transaction) {
            Ok(trial) if trial.error.is_none() => {}
            // Refused. If that is because its receipt exists, an earlier
            // attempt went through without this server hearing of it:
            // only the recipient can redeem a ticket.
            Ok(_) => {
                return match self.rpc.account(&build::receipt_of(&ticket)) {
                    Ok(Some(_)) => Outcome::Redeemed,
                    Ok(None) => Outcome::Refused,
                    Err(_) => Outcome::Later,
                };
            }
            Err(_) => return Outcome::Later,
        }
        let sent = self
            .rpc
            .send(&transaction)
            .and_then(|signature| self.rpc.confirm(&signature, Duration::from_secs(60)));
        match sent {
            Ok(()) => Outcome::Redeemed,
            // Tried again, at no cost if it went through after all.
            Err(Error::Transport(_) | Error::Unconfirmed) => Outcome::Later,
            Err(_) => Outcome::Refused,
        }
    }
}
