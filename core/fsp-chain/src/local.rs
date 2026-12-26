//! A Solana validator on this machine, for tests.
//!
//! Needs `solana-test-validator` on the PATH and the payment program
//! built:
//!
//! ```text
//! cargo build-sbf --manifest-path programs/payment/program/Cargo.toml --features bpf-entrypoint
//! ```
//!
//! [`Validator::start`] returns `None`, having said why, when either is
//! missing, so that a test can pass without the Solana tools.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

use crate::build::{self, MINT_LEN, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM};
use crate::rpc::Rpc;

/// A running validator with the payment program loaded. Dropping it
/// stops the validator and removes its ledger.
pub struct Validator {
    child: Child,
    ledger: PathBuf,
    /// The address the payment program is loaded at.
    pub program: Address,
    /// Where the validator answers requests.
    pub url: String,
}

impl Drop for Validator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.ledger);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map_or(0, |a| a.port())
}

impl Validator {
    /// Starts a validator with the payment program at a new address,
    /// and waits until it answers.
    pub fn start() -> Option<Self> {
        Self::start_with(64)
    }

    /// The same, with slots eight times as short as a cluster's, about
    /// 50 ms, for tests that must outlast a ticket's expiry.
    pub fn start_fast() -> Option<Self> {
        Self::start_with(8)
    }

    fn start_with(ticks_per_slot: u32) -> Option<Self> {
        let so = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../programs/payment/target/deploy/fsp_payment.so");
        if !so.exists() {
            eprintln!(
                "skipped: the payment program is not built ({})",
                so.display()
            );
            return None;
        }
        let program = Keypair::new().pubkey();
        let ledger = std::env::temp_dir().join(format!("fsp-validator-{program}"));
        let rpc_port = free_port();
        let child = Command::new("solana-test-validator")
            .arg("--ledger")
            .arg(&ledger)
            .args(["--reset", "--quiet", "--bind-address", "127.0.0.1"])
            .args(["--ticks-per-slot", &ticks_per_slot.to_string()])
            .args(["--rpc-port", &rpc_port.to_string()])
            .args(["--faucet-port", &free_port().to_string()])
            .args(["--gossip-port", &free_port().to_string()])
            .arg("--bpf-program")
            .arg(program.to_string())
            .arg(&so)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let child = match child {
            Ok(child) => child,
            Err(e) => {
                eprintln!("skipped: solana-test-validator did not start ({e})");
                return None;
            }
        };
        let validator = Self {
            child,
            ledger,
            program,
            url: format!("http://127.0.0.1:{rpc_port}"),
        };
        let rpc = validator.rpc();
        let deadline = Instant::now() + Duration::from_secs(90);
        while rpc.slot().map_or(true, |slot| slot < 2) {
            if Instant::now() > deadline {
                eprintln!("skipped: the validator did not come up");
                return None;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Some(validator)
    }

    /// A client for this validator.
    pub fn rpc(&self) -> Rpc {
        Rpc::new(&self.url)
    }

    /// Makes a test token whose mint authority is `payer`, and returns
    /// its address.
    pub fn new_mint(&self, payer: &Keypair) -> Result<Address, crate::rpc::Error> {
        let rpc = self.rpc();
        let mint = Keypair::new();
        rpc.run(
            &[
                build::create_account(
                    &payer.pubkey(),
                    &mint.pubkey(),
                    rpc.minimum_balance(MINT_LEN)?,
                    MINT_LEN,
                    &TOKEN_PROGRAM,
                ),
                build::init_mint(&mint.pubkey(), &payer.pubkey()),
            ],
            &[payer, &mint],
        )?;
        Ok(mint.pubkey())
    }

    /// Makes a token account of `mint` for `owner` at a new address,
    /// paid for by `payer`.
    pub fn new_token_account(
        &self,
        payer: &Keypair,
        mint: &Address,
        owner: &Address,
    ) -> Result<Address, crate::rpc::Error> {
        let rpc = self.rpc();
        let account = Keypair::new();
        rpc.run(
            &[
                build::create_account(
                    &payer.pubkey(),
                    &account.pubkey(),
                    rpc.minimum_balance(TOKEN_ACCOUNT_LEN)?,
                    TOKEN_ACCOUNT_LEN,
                    &TOKEN_PROGRAM,
                ),
                build::init_token_account(&account.pubkey(), mint, owner),
            ],
            &[payer, &account],
        )?;
        Ok(account.pubkey())
    }
}
