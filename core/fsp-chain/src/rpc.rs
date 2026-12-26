//! A Solana node's JSON-RPC interface, as far as this project uses it.
//!
//! Every read asks for the `confirmed` commitment: what a supermajority
//! of the cluster has voted on, which is seldom rolled back and is a few
//! seconds fresher than `finalized`.

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;

/// Why a request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The node could not be reached, or did not answer in time.
    Transport(String),
    /// The node answered with an error. For a transaction it refused,
    /// `logs` is what the programs printed.
    Node {
        /// The node's message.
        message: String,
        /// The program log, if the node gave one.
        logs: Vec<String>,
    },
    /// The node's answer was not in the expected form.
    Malformed(&'static str),
    /// A transaction was sent and then failed.
    Failed(String),
    /// A transaction was not confirmed in the time allowed. It may still
    /// be.
    Unconfirmed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Transport(why) => write!(f, "the Solana node could not be reached: {why}"),
            Error::Node { message, .. } => write!(f, "the Solana node refused: {message}"),
            Error::Malformed(what) => write!(f, "the Solana node's answer had no {what}"),
            Error::Failed(why) => write!(f, "the transaction failed: {why}"),
            Error::Unconfirmed => write!(f, "the transaction was not confirmed in time"),
        }
    }
}

impl std::error::Error for Error {}

/// An account as the node holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Its balance.
    pub lamports: u64,
    /// The program that owns it.
    pub owner: Address,
    /// Its data.
    pub data: Vec<u8>,
}

/// What simulating a transaction showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Simulation {
    /// Why it would fail, or `None` if it would succeed.
    pub error: Option<String>,
    /// The compute units it used.
    pub units: u64,
    /// What the programs printed.
    pub logs: Vec<String>,
}

/// A connection to one node.
pub struct Rpc {
    url: String,
    agent: ureq::Agent,
}

impl Rpc {
    /// A client for the node at `url`. Nothing is sent until a request
    /// is made.
    pub fn new(url: &str) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .into();
        Self {
            url: url.to_owned(),
            agent,
        }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        // A public node answers 429 to a caller it thinks too eager.
        // Waiting and asking again is what it wants.
        let mut pause = Duration::from_millis(500);
        let mut answer: Value = loop {
            match self.agent.post(&self.url).send_json(&request) {
                Ok(mut response) => {
                    break response
                        .body_mut()
                        .read_json()
                        .map_err(|e| Error::Transport(e.to_string()))?;
                }
                Err(ureq::Error::StatusCode(429)) if pause <= Duration::from_secs(4) => {
                    std::thread::sleep(pause);
                    pause *= 2;
                }
                Err(e) => return Err(Error::Transport(e.to_string())),
            }
        };
        if let Some(error) = answer.get("error") {
            let logs = error["data"]["logs"]
                .as_array()
                .map(|lines| {
                    lines
                        .iter()
                        .filter_map(|l| l.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            return Err(Error::Node {
                message: error["message"]
                    .as_str()
                    .unwrap_or("no reason given")
                    .to_owned(),
                logs,
            });
        }
        Ok(answer["result"].take())
    }

    /// The present slot.
    pub fn slot(&self) -> Result<u64, Error> {
        self.call("getSlot", json!([{ "commitment": "confirmed" }]))?
            .as_u64()
            .ok_or(Error::Malformed("slot"))
    }

    /// The newest slot that can no longer be undone.
    pub fn finalized_slot(&self) -> Result<u64, Error> {
        self.call("getSlot", json!([{ "commitment": "finalized" }]))?
            .as_u64()
            .ok_or(Error::Malformed("slot"))
    }

    /// The first slot from `from` to `to`, both included, that has a
    /// finalized block. Leaders skip slots, so it need not be `from`.
    pub fn first_block(&self, from: u64, to: u64) -> Result<Option<u64>, Error> {
        let answer = self.call(
            "getBlocks",
            json!([from, to, { "commitment": "finalized" }]),
        )?;
        let slots = answer.as_array().ok_or(Error::Malformed("blocks"))?;
        Ok(slots.first().and_then(Value::as_u64))
    }

    /// The hash of the finalized block at `slot`.
    pub fn block_hash(&self, slot: u64) -> Result<[u8; 32], Error> {
        let answer = self.call(
            "getBlock",
            json!([slot, {
                "commitment": "finalized",
                "transactionDetails": "none",
                "rewards": false,
                "maxSupportedTransactionVersion": 0,
            }]),
        )?;
        answer["blockhash"]
            .as_str()
            .and_then(|s| Hash::from_str(s).ok())
            .map(|h| h.to_bytes())
            .ok_or(Error::Malformed("block hash"))
    }

    /// A recent block hash, which a transaction must name to be accepted.
    pub fn latest_blockhash(&self) -> Result<Hash, Error> {
        let answer = self.call("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))?;
        answer["value"]["blockhash"]
            .as_str()
            .and_then(|s| Hash::from_str(s).ok())
            .ok_or(Error::Malformed("block hash"))
    }

    /// The lamports an account of `len` bytes must hold to stay.
    pub fn minimum_balance(&self, len: usize) -> Result<u64, Error> {
        self.call("getMinimumBalanceForRentExemption", json!([len]))?
            .as_u64()
            .ok_or(Error::Malformed("balance"))
    }

    /// The accounts at `addresses`, all as of the same slot. `None` for
    /// one that does not exist.
    pub fn accounts(&self, addresses: &[Address]) -> Result<Vec<Option<Account>>, Error> {
        let names: Vec<String> = addresses.iter().map(Address::to_string).collect();
        let answer = self.call(
            "getMultipleAccounts",
            json!([names, { "commitment": "confirmed", "encoding": "base64" }]),
        )?;
        let values = answer["value"]
            .as_array()
            .ok_or(Error::Malformed("accounts"))?;
        if values.len() != addresses.len() {
            return Err(Error::Malformed("account for each address"));
        }
        values
            .iter()
            .map(|value| {
                if value.is_null() {
                    return Ok(None);
                }
                let account = (|| {
                    Some(Account {
                        lamports: value["lamports"].as_u64()?,
                        owner: Address::from_str(value["owner"].as_str()?).ok()?,
                        data: BASE64.decode(value["data"][0].as_str()?).ok()?,
                    })
                })();
                account.map(Some).ok_or(Error::Malformed("account"))
            })
            .collect()
    }

    /// The account at `address`, or `None` if there is none.
    pub fn account(&self, address: &Address) -> Result<Option<Account>, Error> {
        Ok(self.accounts(&[*address])?.pop().flatten())
    }

    /// The balance of the token account at `address`, or `None` if it is
    /// not a token account.
    pub fn tokens(&self, address: &Address) -> Result<Option<u64>, Error> {
        Ok(self.account(address)?.and_then(|account| {
            (account.owner == crate::build::TOKEN_PROGRAM
                && account.data.len() == crate::build::TOKEN_ACCOUNT_LEN)
                .then(|| u64::from_le_bytes(account.data[64..72].try_into().expect("eight bytes")))
        }))
    }

    /// Builds and signs a transaction paid for by the first of `signers`.
    pub fn transaction(
        &self,
        instructions: &[Instruction],
        signers: &[&Keypair],
    ) -> Result<Transaction, Error> {
        let payer = signers.first().ok_or(Error::Malformed("signer"))?.pubkey();
        Ok(Transaction::new_signed_with_payer(
            instructions,
            Some(&payer),
            signers,
            self.latest_blockhash()?,
        ))
    }

    /// The length of a transaction as sent, which a cluster limits to
    /// 1,232 bytes.
    pub fn wire_len(transaction: &Transaction) -> usize {
        bincode::serialize(transaction).map_or(0, |bytes| bytes.len())
    }

    fn encoded(transaction: &Transaction) -> String {
        BASE64.encode(bincode::serialize(transaction).expect("a transaction serializes"))
    }

    /// Runs a transaction without sending it, as of now. Costs nothing.
    pub fn simulate(&self, transaction: &Transaction) -> Result<Simulation, Error> {
        let answer = self.call(
            "simulateTransaction",
            json!([Self::encoded(transaction), {
                "commitment": "confirmed", "encoding": "base64", "sigVerify": true,
            }]),
        )?;
        let value = &answer["value"];
        Ok(Simulation {
            error: (!value["err"].is_null()).then(|| value["err"].to_string()),
            units: value["unitsConsumed"].as_u64().unwrap_or(0),
            logs: value["logs"]
                .as_array()
                .map(|lines| {
                    lines
                        .iter()
                        .filter_map(|l| l.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// Sends a transaction and returns its signature, by which it is
    /// known afterward. The node runs it first and refuses one that
    /// would fail, so a refused transaction costs no fee.
    pub fn send(&self, transaction: &Transaction) -> Result<String, Error> {
        self.call(
            "sendTransaction",
            json!([Self::encoded(transaction), {
                "encoding": "base64", "preflightCommitment": "confirmed",
            }]),
        )?
        .as_str()
        .map(str::to_owned)
        .ok_or(Error::Malformed("signature"))
    }

    /// Whether the transaction with this signature is confirmed: `None`
    /// if not yet, `Some(Err)` if it ran and failed.
    pub fn status(&self, signature: &str) -> Result<Option<Result<(), String>>, Error> {
        let answer = self.call("getSignatureStatuses", json!([[signature]]))?;
        let status = &answer["value"][0];
        if status.is_null() {
            return Ok(None);
        }
        if !status["err"].is_null() {
            return Ok(Some(Err(status["err"].to_string())));
        }
        let level = status["confirmationStatus"].as_str().unwrap_or("");
        Ok(matches!(level, "confirmed" | "finalized").then_some(Ok(())))
    }

    /// Waits until the transaction is confirmed.
    pub fn confirm(&self, signature: &str, patience: Duration) -> Result<(), Error> {
        let deadline = Instant::now() + patience;
        loop {
            match self.status(signature)? {
                Some(Ok(())) => return Ok(()),
                Some(Err(why)) => return Err(Error::Failed(why)),
                None if Instant::now() >= deadline => return Err(Error::Unconfirmed),
                // Often enough for a person, seldom enough for a public node.
                None => std::thread::sleep(Duration::from_millis(750)),
            }
        }
    }

    /// Builds, signs, sends, and waits for a transaction paid for by the
    /// first of `signers`. Returns its signature.
    pub fn run(&self, instructions: &[Instruction], signers: &[&Keypair]) -> Result<String, Error> {
        let signature = self.send(&self.transaction(instructions, signers)?)?;
        self.confirm(&signature, Duration::from_secs(60))?;
        Ok(signature)
    }

    /// Asks the node's faucet for lamports. Test clusters only.
    pub fn airdrop(&self, to: &Address, lamports: u64) -> Result<(), Error> {
        let answer = self.call("requestAirdrop", json!([to.to_string(), lamports]))?;
        let signature = answer.as_str().ok_or(Error::Malformed("signature"))?;
        self.confirm(signature, Duration::from_secs(60))
    }
}
