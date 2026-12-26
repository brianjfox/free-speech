//! The Free Speech client, as a network extension calls it.
//!
//! [`Running`] is the whole client behind three calls: start, hand in a
//! packet, stop. It is safe Rust and can be used and tested as such. The
//! [`c`] module puts the same three calls behind a C interface, declared
//! in `include/fsp.h`, for the Swift of the Apple extensions.

pub mod c;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fsp_control::{Value, json};
use fsp_tunnel::{Config, Counters};
use speech::bridge::{self, Bridge};
use speech::chain_from_hex;
use speech::client::Client;
use speech::wallet::{Settings, Wallet};

/// How a tunnel is to behave.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Refuse connections that are not TLS. The protocol carries nothing
    /// else, so this is off only for tests against a plain server.
    pub require_tls: bool,
    /// Give names IPv6 addresses as well. Only where the system routes
    /// the tunnel's IPv6 range into it.
    pub answer_ipv6: bool,
    /// Carry a connection made to an address rather than a name, under
    /// the server name in its TLS greeting. For when the system routes
    /// everything into the tunnel.
    pub carry_addresses: bool,
}

/// A wallet as the application describes it: a JSON object with `rpc`,
/// `program`, and `mint`, the ticket key as `ticket_key`, and for the
/// wallet functions the owner key as `owner_key`. Keys are 64
/// hexadecimal digits.
struct Described {
    settings: Settings,
    ticket_secret: [u8; 32],
    owner_secret: Option<[u8; 32]>,
}

fn key(value: &Value) -> Option<[u8; 32]> {
    let text = value.as_str()?;
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn described(wallet: &str) -> Result<Described, String> {
    let value = fsp_control::parse(wallet).ok_or("the wallet is not described in JSON")?;
    let address = |name: &str| {
        value[name]
            .as_str()
            .and_then(|s| s.trim().parse::<fsp_chain::Address>().ok())
            .ok_or(format!("the wallet's {name} is not an address"))
    };
    Ok(Described {
        settings: Settings {
            rpc: value["rpc"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("the wallet names no Solana node")?
                .to_owned(),
            program: address("program")?,
            mint: address("mint")?,
        },
        ticket_secret: key(&value["ticket_key"]).ok_or("the wallet has no ticket key")?,
        owner_secret: key(&value["owner_key"]),
    })
}

fn whole(wallet: &str) -> Result<Wallet, String> {
    let d = described(wallet)?;
    let owner = d.owner_secret.ok_or("the wallet has no owner key")?;
    Ok(Wallet::from_keys(d.settings, owner, d.ticket_secret))
}

/// How the wallet described by `wallet` stands on the chain, as JSON:
/// `ok`, and either `error` or the owner's address, its lamports and
/// tokens, and the deposit's fund, escrow, and claims if there is one.
pub fn wallet_standing(wallet: &str) -> String {
    let standing = whole(wallet).and_then(|w| Ok((w.ticket_key(), w.standing()?)));
    match standing {
        Ok((ticket_key, s)) => json!({
            "ok": true,
            "owner": s.owner.to_string(),
            "purse": s.purse.to_string(),
            "ticket_key": ticket_key.to_string(),
            "lamports": s.lamports,
            "tokens": s.tokens,
            "deposit": s.deposit.map(|d| json!({
                "fund": d.fund,
                "escrow": d.escrow,
                "claims": d.record.claims,
            })),
        }),
        Err(why) => json!({ "ok": false, "error": why }),
    }
    .to_string()
}

/// Moves tokens from the wallet described by `wallet` into its deposit,
/// opening the deposit if there is none. Amounts are in base units.
pub fn wallet_deposit(wallet: &str, fund: u64, escrow: u64) -> Result<(), String> {
    whole(wallet)?.deposit(fund, escrow)
}

/// A running tunnel: the packet core, the client, and their threads.
pub struct Running {
    packets: Option<Sender<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    status: Arc<Mutex<Value>>,
    counters: Arc<Mutex<Counters>>,
    threads: Vec<JoinHandle<()>>,
}

impl Running {
    /// Starts a tunnel to the server with the contact record `contact`
    /// (hexadecimal). Each packet for the operating system is handed to
    /// `out`, on a thread of the tunnel's.
    pub fn start(
        contact: &str,
        wallet: Option<&str>,
        options: Options,
        mut out: impl FnMut(&[u8]) + Send + 'static,
    ) -> Result<Self, String> {
        let chain = chain_from_hex(contact).ok_or("that is not a contact record")?;
        let mut seed = [0u8; 8];
        getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
        let config = Config {
            require_tls: options.require_tls,
            answer_aaaa: options.answer_ipv6,
            sni_for_unmapped: options.carry_addresses,
            random_seed: u64::from_le_bytes(seed),
            ..Config::default()
        };

        let (events, from_local) = channel();
        let mut bridge = Bridge::new(config, events).map_err(|e| e.to_string())?;
        let mut client = Client::new(from_local);
        if let Some(wallet) = wallet {
            let d = described(wallet)?;
            client.set_wallet(Some(speech::wallet::for_paying(
                &d.settings,
                d.ticket_secret,
            )));
        }
        client.connect_chain(chain)?;

        let stop = Arc::new(AtomicBool::new(false));
        let status = Arc::new(Mutex::new(json!({ "state": "connecting" })));
        let counters = Arc::new(Mutex::new(Counters::default()));
        let (packets, arriving) = channel::<Vec<u8>>();

        let shared = counters.clone();
        let carrying = thread::spawn(move || {
            // Ends when `packets` is dropped.
            bridge::run(&mut bridge, &arriving, &shared, |packet| {
                out(packet);
                true
            });
        });
        let (stopping, reporting) = (stop.clone(), status.clone());
        let connecting = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                client.step(Duration::from_millis(20));
                let totals = client.totals();
                let now = json!({
                    "state": client.state().name(),
                    "detail": client.state().detail(),
                    "server": client.server_address().map(|a| a.to_string()),
                    "connections": client.streams(),
                    "carried": totals.carried,
                    "refused": totals.refused,
                    "bytes_up": totals.bytes_up,
                    "bytes_down": totals.bytes_down,
                    "hops": client.hops(),
                    "tickets": totals.tickets,
                    "paid": totals.paid,
                });
                if let Ok(mut status) = reporting.lock() {
                    *status = now;
                }
            }
            client.disconnect();
        });

        Ok(Self {
            packets: Some(packets),
            stop,
            status,
            counters,
            threads: vec![carrying, connecting],
        })
    }

    /// Takes one IP packet from the operating system.
    pub fn packet(&self, packet: &[u8]) {
        if let Some(packets) = &self.packets {
            let _ = packets.send(packet.to_vec());
        }
    }

    /// The tunnel's state as JSON: the client's state and figures, and
    /// counts of what the tunnel carried and refused. No host names.
    pub fn status(&self) -> String {
        let mut status = self
            .status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| json!({}));
        let c = self.counters.lock().map(|c| *c).unwrap_or_default();
        status["tunnel"] = json!({
            "flows_opened": c.flows_opened,
            "dns_answered": c.dns_answered,
            "not_tls": c.not_tls,
            "tls_check": c.tls_check,
            "udp": c.udp,
            "quic": c.quic,
            "no_host_name": c.no_host_name,
            "refused": c.refused,
            "failed": c.failed,
        });
        status.to_string()
    }

    /// Stops the tunnel and waits for its threads, after which the
    /// packet callback is never called again.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.packets = None;
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// The IP address of the server a contact record (hexadecimal) names, or
/// `None` if it is not a contact record that its key signed.
pub fn server_address(contact: &str) -> Option<String> {
    // The first of a chain is the one the client's packets go to.
    let record = chain_from_hex(contact)?.into_iter().next()?;
    if !speech::client::contact_is_authentic(&record) {
        return None;
    }
    let v6 = std::net::Ipv6Addr::from(record.address);
    Some(match v6.to_ipv4_mapped() {
        Some(v4) => v4.to_string(),
        None => v6.to_string(),
    })
}
