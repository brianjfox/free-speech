//! The client's wallet: the keys it pays with, its deposit, and the
//! Solana node it reads them through.
//!
//! Two keys are kept in the state directory. The owner key holds the
//! person's tokens and SOL, opens the deposit, and alone can withdraw
//! from it. The ticket key signs tickets against the deposit and can do
//! nothing else, so it is the only one the running client needs.
//!
//! This first wallet reads the chain from one node it is told about,
//! directly, which shows that node the client's address.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fsp_chain::build::{self, DepositAddresses};
use fsp_chain::deposit::{self, DepositState};
use fsp_chain::rpc::Rpc;
use fsp_chain::{Address, Keypair, Signer};
use fsp_control::{Value, json};

const SETTINGS_FILE: &str = "wallet.json";
const OWNER_FILE: &str = "owner.key";
const TICKET_FILE: &str = "ticket.key";

/// Where the wallet's deposit is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The Solana node to use.
    pub rpc: String,
    /// The payment program.
    pub program: Address,
    /// The token.
    pub mint: Address,
}

/// A wallet that has been set up.
pub struct Wallet {
    /// Where its deposit is.
    pub settings: Settings,
    owner: Keypair,
    ticket_secret: [u8; 32],
}

/// How the wallet stands on the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// The owner key's address, which is where SOL for fees goes.
    pub owner: Address,
    /// The token account the owner's tokens are expected in.
    pub purse: Address,
    /// The owner's SOL, in lamports.
    pub lamports: u64,
    /// The owner's tokens outside the deposit, in base units.
    pub tokens: u64,
    /// The deposit, if it has been opened.
    pub deposit: Option<DepositState>,
    /// The slot at which this was read.
    pub slot: u64,
}

fn secret(path: &Path) -> Result<[u8; 32], String> {
    let problem = |e: std::io::Error| format!("{}: {e}", path.display());
    match std::fs::read(path) {
        Ok(bytes) => bytes
            .try_into()
            .map_err(|_| format!("{} has the wrong length", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut bytes = [0u8; 32];
            getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(problem)?;
            file.write_all(&bytes).map_err(problem)?;
            file.sync_all().map_err(problem)?;
            Ok(bytes)
        }
        Err(e) => Err(problem(e)),
    }
}

impl Wallet {
    /// Sets the wallet up in the state directory `dir`, making its keys
    /// if it has none. Setting up again changes the settings and keeps
    /// the keys.
    pub fn setup(dir: &Path, settings: &Settings) -> Result<Self, String> {
        let text = json!({
            "rpc": settings.rpc,
            "program": settings.program.to_string(),
            "mint": settings.mint.to_string(),
        });
        let path = dir.join(SETTINGS_FILE);
        std::fs::write(&path, format!("{text}\n"))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Self::load(dir)?.ok_or_else(|| "the wallet could not be read back".to_owned())
    }

    /// The wallet in the state directory `dir`, if one has been set up.
    pub fn load(dir: &Path) -> Result<Option<Self>, String> {
        let path = dir.join(SETTINGS_FILE);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let damaged = || format!("{} is damaged", path.display());
        let value: Value = fsp_control::parse(&text).ok_or_else(damaged)?;
        let address = |key: &str| value[key].as_str().and_then(|s| s.parse::<Address>().ok());
        let settings = Settings {
            rpc: value["rpc"].as_str().ok_or_else(damaged)?.to_owned(),
            program: address("program").ok_or_else(damaged)?,
            mint: address("mint").ok_or_else(damaged)?,
        };
        Ok(Some(Self::from_keys(
            settings,
            secret(&dir.join(OWNER_FILE))?,
            secret(&dir.join(TICKET_FILE))?,
        )))
    }

    /// A wallet whose keys are kept somewhere other than a state
    /// directory, such as the system's key store.
    pub fn from_keys(settings: Settings, owner_secret: [u8; 32], ticket_secret: [u8; 32]) -> Self {
        Self {
            settings,
            owner: Keypair::new_from_array(owner_secret),
            ticket_secret,
        }
    }

    /// The owner key's address.
    pub fn owner(&self) -> Address {
        self.owner.pubkey()
    }

    /// The ticket key's address, which names the deposit.
    pub fn ticket_key(&self) -> Address {
        Keypair::new_from_array(self.ticket_secret).pubkey()
    }

    /// What the running client needs of the wallet. Starts a thread that
    /// keeps the slot current for as long as the process lives.
    pub fn for_client(&self) -> crate::client::Wallet {
        for_paying(&self.settings, self.ticket_secret)
    }

    /// Reads how the wallet stands.
    pub fn standing(&self) -> Result<Standing, String> {
        let rpc = Rpc::new(&self.settings.rpc);
        let owner = self.owner();
        let purse = build::associated_token_account(&owner, &self.settings.mint);
        let failed = |e: fsp_chain::rpc::Error| e.to_string();
        Ok(Standing {
            owner,
            purse,
            lamports: rpc
                .account(&owner)
                .map_err(failed)?
                .map_or(0, |a| a.lamports),
            tokens: rpc.tokens(&purse).map_err(failed)?.unwrap_or(0),
            deposit: deposit::read(&rpc, &self.settings.program, &self.ticket_key().to_bytes())
                .map_err(failed)?,
            slot: rpc.slot().map_err(failed)?,
        })
    }

    fn send(&self, instructions: &[fsp_chain::Instruction]) -> Result<(), String> {
        Rpc::new(&self.settings.rpc)
            .run(instructions, &[&self.owner])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn deposit_addresses(&self) -> DepositAddresses {
        DepositAddresses::of(&self.settings.program, &self.ticket_key().to_bytes())
    }

    /// Asks to withdraw up to these amounts from the deposit, in base
    /// units. The program makes the wallet wait, about a day, so that a
    /// seller holding a winning ticket can redeem it first. Sellers see
    /// the request, and stop accepting tickets the deposit will not
    /// cover once it is completed.
    pub fn request_withdrawal(&self, fund: u64, escrow: u64) -> Result<(), String> {
        self.send(&[build::request_withdrawal(
            &self.settings.program,
            &self.owner(),
            &self.deposit_addresses().deposit,
            fund,
            escrow,
        )])
    }

    /// Takes back a request to withdraw.
    pub fn cancel_withdrawal(&self) -> Result<(), String> {
        self.send(&[build::cancel_withdrawal(
            &self.settings.program,
            &self.owner(),
            &self.deposit_addresses().deposit,
        )])
    }

    /// Completes a withdrawal whose wait is over, into the owner's token
    /// account, which is made first if it is gone.
    pub fn complete_withdrawal(&self) -> Result<(), String> {
        let owner = self.owner();
        self.send(&[
            build::create_associated_token_account(&owner, &owner, &self.settings.mint),
            build::complete_withdrawal(
                &self.settings.program,
                &owner,
                &self.deposit_addresses(),
                &build::associated_token_account(&owner, &self.settings.mint),
            ),
        ])
    }

    /// Moves tokens from the owner's token account into the deposit,
    /// opening the deposit first if there is none. Amounts are in base
    /// units. Tokens in the fund pay winning tickets. Tokens in the
    /// escrow are what the wallet stands to lose if it ever writes a
    /// ticket the fund cannot pay.
    pub fn deposit(&self, fund: u64, escrow: u64) -> Result<(), String> {
        let rpc = Rpc::new(&self.settings.rpc);
        let standing = self.standing()?;
        if standing.tokens < fund.saturating_add(escrow) {
            return Err(format!(
                "the wallet holds {} base units of the token, in {}, which is less than that",
                standing.tokens, standing.purse
            ));
        }
        let ticket_key = Keypair::new_from_array(self.ticket_secret);
        let at = DepositAddresses::of(&self.settings.program, &ticket_key.pubkey().to_bytes());
        let owner = self.owner();
        let mut instructions = Vec::new();
        if standing.deposit.is_none() {
            instructions.push(build::open_deposit(
                &self.settings.program,
                &owner,
                &ticket_key.pubkey(),
                &owner,
                &self.settings.mint,
            ));
        }
        for (to, amount) in [(at.fund, fund), (at.escrow, escrow)] {
            if amount > 0 {
                instructions.push(build::token_transfer(&standing.purse, &to, &owner, amount));
            }
        }
        if instructions.is_empty() {
            return Ok(());
        }
        rpc.run(&instructions, &[&self.owner, &ticket_key])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// What a running client needs in order to pay: the ticket key and where
/// its deposit is, without the owner key. Starts a thread that keeps the
/// slot current for as long as the result is held.
pub fn for_paying(settings: &Settings, ticket_secret: [u8; 32]) -> crate::client::Wallet {
    crate::client::Wallet {
        ticket_secret,
        program: settings.program.to_bytes(),
        mint: settings.mint.to_bytes(),
        slot: follow_slot(&settings.rpc),
    }
}

/// Reads the slot from the node at `url` now and every two seconds from
/// now on, on a thread of its own. The value is zero until the first
/// read succeeds.
pub fn follow_slot(url: &str) -> Arc<AtomicU64> {
    let slot = Arc::new(AtomicU64::new(0));
    let (shared, rpc) = (slot.clone(), Rpc::new(url));
    let _ = std::thread::Builder::new()
        .name("slot".into())
        .spawn(move || {
            // Ends with the process, or when nobody holds the value.
            while Arc::strong_count(&shared) > 1 {
                if let Ok(now) = rpc.slot() {
                    shared.store(now, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    slot
}
