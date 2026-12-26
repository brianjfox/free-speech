//! Free Speech server daemon.
//!
//! ```text
//! peddlerd run --listen <ip:port> [--state <dir>] [--proxy | --open-proxy]
//!              [--allow <pattern>[:port,...]]... [--port <n>]...
//!              [--control <socket>] [--stay-awake] [--allow-private]
//!              [--price <n> --rpc <url> --program <address> --mint <address>
//!               [--min-escrow <n>]]
//!              [--found | --join <record>]
//! peddlerd version
//! ```

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use fsp_chain::Address;
use fsp_chain::cycles::Cycles;
use fsp_control::{ControlServer, Value, json};
use fsp_proto::medallion::Network;
use fsp_wire::contact::{CONTACT_LEN, ContactRecord};
use fsp_wire::hostname::Pattern;
use fsp_wire::services::WhitelistEntry;
use peddlerd::payments::PaymentOptions;
use peddlerd::platform;
use peddlerd::server::{MemberOptions, Options, Server};
use peddlerd::state::State;

const USAGE: &str = "\
usage: peddlerd run --listen <ip:port> [options]
       peddlerd recipient [--state <dir>]   the address a charging server
                           is paid through, which needs SOL before the
                           server first starts
       peddlerd test-market --out <dir> <name>=<ip:port> ...
                           makes a test Market of the servers named: a
                           state directory for each, holding its place
       peddlerd version

options:
  --bind <ip:port>    the address to bind, where it differs from --listen:
                      behind a router or a cloud provider's address
                      translation, --listen is the public address that
                      customers send to and --bind is this machine's own
  --state <dir>       where keys and state are kept (default: a directory
                      of this user's)
  --control <socket>  where control programs reach the daemon (default:
                      control.sock in the state directory)
  --stay-awake        keep the machine from idle sleep while serving
  --proxy             proxy to the hosts given with --allow
  --open-proxy        proxy to any host (see the operator notes first)
  --allow <pattern>   host name or *.suffix a proxy may connect to; add
                      :port,port to allow ports other than 443
  --port <n>          port an open proxy may connect to (default: any)
  --allow-private     allow connections to private addresses (tests only)
  --peer <record>     another server, by its contact record, to keep a
                      link to, so that customers can have their routes
                      extended to it. May be given more than once
  --market <file>     this server's place in a test Market (place.json,
                      made by peddlerd test-market)
  --found             found a Market: take a position in a new one, alone,
                      for other servers to join. Needs --rpc
  --join <record>     join the Market that the server with this contact
                      record belongs to. The server makes its own
                      Medallions, finds the servers its routing table
                      must list, has them sign it, and takes a new
                      position before the old one expires. Needs --rpc:
                      the Market keeps time by the Solana cluster, and
                      every member must use the same one

to charge (all four together; without them the server charges nothing):
  --price <n>         the price of a gibibyte, in the token's base units
  --rpc <url>         the Solana node to use
  --program <address> the payment program
  --mint <address>    the token
  --min-escrow <n>    the least penalty escrow a customer's deposit must
                      hold, in base units (default 0)";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn contact_from_hex(text: &str) -> Option<ContactRecord> {
    let text = text.trim();
    if text.len() != 2 * CONTACT_LEN || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; CONTACT_LEN];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    ContactRecord::decode(&bytes).ok()
}

fn parse_allow(arg: &str) -> Result<WhitelistEntry, String> {
    let (pattern, ports) = match arg.split_once(':') {
        Some((p, ports)) => (
            p,
            ports
                .split(',')
                .map(|s| s.parse::<u16>().map_err(|_| format!("bad port in {arg}")))
                .collect::<Result<Vec<_>, _>>()?,
        ),
        None => (arg, vec![]),
    };
    Pattern::parse(pattern.as_bytes()).map_err(|e| format!("{pattern}: {e}"))?;
    Ok(WhitelistEntry {
        pattern: pattern.to_owned(),
        ports,
    })
}

fn run(args: &[String]) -> Result<(), String> {
    let mut listen = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut options = Options {
        listen: "127.0.0.1:0".parse().expect("literal"),
        bind: None,
        proxy: false,
        open_proxy: false,
        whitelist: vec![],
        open_proxy_ports: vec![],
        allow_private: false,
        slot: 0,
        payments: None,
        peers: vec![],
        market: None,
        member: None,
    };
    let mut control_path: Option<PathBuf> = None;
    let mut stay_awake = false;
    let (mut found, mut join) = (false, None);
    let (mut price, mut rpc, mut program, mut mint, mut min_escrow) = (None, None, None, None, 0);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--listen" => {
                listen = Some(value()?.parse().map_err(|_| "bad --listen address")?);
            }
            "--bind" => {
                options.bind = Some(value()?.parse().map_err(|_| "bad --bind address")?);
            }
            "--state" => state_dir = Some(value()?.into()),
            "--proxy" => options.proxy = true,
            "--open-proxy" => {
                options.proxy = true;
                options.open_proxy = true;
            }
            "--allow" => options.whitelist.push(parse_allow(value()?)?),
            "--port" => options
                .open_proxy_ports
                .push(value()?.parse().map_err(|_| "bad --port")?),
            "--allow-private" => options.allow_private = true,
            "--control" => control_path = Some(value()?.into()),
            "--stay-awake" => stay_awake = true,
            "--peer" => options
                .peers
                .push(contact_from_hex(value()?).ok_or("--peer needs a contact record")?),
            "--market" => {
                let path = PathBuf::from(value()?);
                options.market = Some(
                    peddlerd::market::Place::load(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?,
                );
            }
            "--found" => found = true,
            "--join" => {
                join = Some(contact_from_hex(value()?).ok_or("--join needs a contact record")?);
            }
            "--price" => price = Some(value()?.parse::<u64>().map_err(|_| "bad --price")?),
            "--rpc" => rpc = Some(value()?.clone()),
            "--program" => {
                program = Some(value()?.parse::<Address>().map_err(|_| "bad --program")?);
            }
            "--mint" => mint = Some(value()?.parse::<Address>().map_err(|_| "bad --mint")?),
            "--min-escrow" => min_escrow = value()?.parse().map_err(|_| "bad --min-escrow")?,
            other => return Err(format!("unknown option {other}")),
        }
    }
    options.listen = listen.ok_or("--listen is required")?;
    if found || join.is_some() {
        if found && join.is_some() {
            return Err("give --found or --join, not both".into());
        }
        if options.market.is_some() || !options.peers.is_empty() {
            return Err("--found and --join do not go with --market or --peer".into());
        }
        let url = rpc
            .as_deref()
            .ok_or("--found and --join need --rpc: the Market keeps time by the chain")?;
        let network = Network::provisional();
        let history = network.regeneration_slots / network.cycle_slots + 2;
        options.member = Some(MemberOptions {
            network,
            entry: join,
            chain: Arc::new(Cycles::start(url, network.cycle_slots, history)),
        });
    }
    let member = options.member.is_some();
    options.payments = match (price, rpc, program, mint) {
        (None, None, None, None) => None,
        (None, Some(_), None, None) if member => None,
        (Some(price), Some(rpc), Some(program), Some(mint)) if price > 0 => {
            let mut payments = PaymentOptions::new(rpc, program, mint, price);
            payments.min_escrow = min_escrow;
            Some(payments)
        }
        _ => return Err("to charge, give all of --price, --rpc, --program, and --mint".into()),
    };
    let state_dir = state_dir
        .or_else(platform::default_state_dir)
        .ok_or("--state is required")?;
    if options.listen.ip().is_unspecified() {
        return Err("--listen must name the address customers will send to".into());
    }

    let state = State::open(&state_dir).map_err(|e| format!("{}: {e}", state_dir.display()))?;
    platform::exclude_from_backup(&state_dir);
    let mut server = Server::start(&state, &options).map_err(|e| e.to_string())?;
    let control_path = control_path.unwrap_or_else(|| state_dir.join(fsp_control::SOCKET_NAME));
    let mut control = ControlServer::bind(&control_path)
        .map_err(|e| format!("{}: {e}", control_path.display()))?;
    let awake = stay_awake.then(platform::Awake::hold);
    eprintln!(
        "peddlerd {} listening on {}",
        env!("CARGO_PKG_VERSION"),
        server.local_addr()
    );
    if options.allow_private {
        eprintln!("WARNING: connections to private addresses are allowed. Tests only.");
    }
    if stay_awake && !awake.as_ref().is_some_and(platform::Awake::is_held) {
        eprintln!("warning: this system offers no way to prevent idle sleep");
    }
    if let Some(payments) = server.payments() {
        eprintln!(
            "charging {} base units of {} a gibibyte; paid into {}; fees paid by {}",
            payments.options().price,
            payments.options().mint,
            payments.payout(),
            payments.recipient()
        );
    }
    eprintln!("contact record:");
    println!("{}", hex(&server.contact().encode()));
    // Standard output may be a pipe or a file, which is not flushed line
    // by line.
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let roles = match (options.proxy, options.open_proxy) {
        (_, true) => "open proxy",
        (true, false) => "proxy",
        (false, false) => "relay",
    };
    let mut quit = false;
    while !quit {
        server
            .step(Duration::from_millis(20))
            .map_err(|e| e.to_string())?;
        control.poll(&mut |request| {
            answer(
                request,
                &mut server,
                roles,
                awake.as_ref().is_some_and(platform::Awake::is_held),
                &mut quit,
            )
        });
    }
    Ok(())
}

/// Answers one request from a control program.
fn answer(
    request: &Value,
    server: &mut Server,
    roles: &str,
    awake: bool,
    quit: &mut bool,
) -> Value {
    match request["command"].as_str() {
        Some("status") => {
            let (cells_in, cells_out) = server.cells();
            let payments = match server.payments() {
                Some(payments) => {
                    let figures = payments.figures();
                    json!({
                        "price": payments.options().price,
                        "mint": payments.options().mint.to_string(),
                        "recipient": payments.recipient().to_string(),
                        "payout_account": payments.payout().to_string(),
                        "slot": payments.slot(),
                        "tickets_waiting": figures.waiting,
                        "tickets_redeemed": figures.redeemed,
                        "tickets_refused": figures.refused,
                        "balance": figures.balance,
                        "receipts_open": figures.receipts_open,
                        "receipts_closed": figures.receipts_closed,
                        "owed": figures.owed,
                    })
                }
                None => Value::Null,
            };
            json!({
                "ok": true,
                "program": "peddlerd",
                "version": env!("CARGO_PKG_VERSION"),
                "listening": server.local_addr().to_string(),
                "roles": roles,
                "paused": server.paused(),
                "staying_awake": awake,
                "uptime_seconds": server.uptime().as_secs(),
                "links": server.link_count(),
                "market_address": server.market_address().map(|a| hex(&a)),
                "service_links": server.service_links(),
                "member": server.membership().is_some(),
                "listed": server.listed().len(),
                "table": server.listed().iter().map(|a| hex(a)).collect::<Vec<_>>(),
                "membership": server.membership(),
                "peers": server.peers().0,
                "peers_up": server.peers().1,
                "routes": server.route_count(),
                "connections": server.connection_count(),
                "cells_in": cells_in,
                "cells_out": cells_out,
                "winning_tickets": server.winners(),
                "charging": server.payments().is_some(),
                "payments": payments,
            })
        }
        Some("contact") => json!({ "ok": true, "contact": hex(&server.contact().encode()) }),
        Some("pause") => {
            server.set_paused(true);
            fsp_control::ok()
        }
        Some("resume") => {
            server.set_paused(false);
            fsp_control::ok()
        }
        Some("quit") => {
            *quit = true;
            fsp_control::ok()
        }
        _ => fsp_control::error("unknown command"),
    }
}

/// Prints the address tickets are made out to, making its key if there
/// is none.
fn recipient(args: &[String]) -> Result<(), String> {
    let state_dir = match args {
        [] => platform::default_state_dir().ok_or("--state is required")?,
        [flag, dir] if flag == "--state" => PathBuf::from(dir),
        _ => return Err(USAGE.to_owned()),
    };
    let state = State::open(&state_dir).map_err(|e| format!("{}: {e}", state_dir.display()))?;
    let address = peddlerd::payments::recipient(&state).map_err(|e| e.to_string())?;
    println!("{address}");
    Ok(())
}

/// Makes a test Market: a state directory for each server named, each
/// holding that server's place.
fn test_market(args: &[String]) -> Result<(), String> {
    let usage = "usage: peddlerd test-market --out <dir> <name>=<ip:port> ...";
    let [flag, out, servers @ ..] = args else {
        return Err(usage.to_owned());
    };
    if flag != "--out" || servers.len() < 2 {
        return Err(usage.to_owned());
    }
    let out = PathBuf::from(out);
    let mut names = Vec::new();
    let mut members = Vec::new();
    for server in servers {
        let (name, address) = server.split_once('=').ok_or(usage)?;
        let address: std::net::SocketAddr = address
            .parse()
            .map_err(|_| format!("{address} is not an address and port"))?;
        let dir = out.join(name);
        let state = State::open(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        members.push(peddlerd::market::Member {
            continuity_secret: state.continuity_secret,
            record: peddlerd::server::contact_record(&state, address, 0),
        });
        names.push((name, dir, address));
    }
    let description = peddlerd::market::new_description().map_err(|e| e.to_string())?;
    let places = peddlerd::market::make(&description, &members).map_err(|e| e.to_string())?;
    let path = out.join("market.json");
    std::fs::write(&path, format!("{:#}\n", description.to_json()))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    for (((name, dir, address), place), member) in names.iter().zip(&places).zip(&members) {
        let path = dir.join("place.json");
        place
            .save(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::write(dir.join("contact"), hex(&member.record.encode()) + "\n")
            .map_err(|e| e.to_string())?;
        println!(
            "{name}  {address}  address {}  lists {}",
            &hex(&place.address())[..16],
            place.neighbors.len()
        );
    }
    println!(
        "A test Market of {} servers. Give each server its directory, and start it with",
        places.len()
    );
    println!(
        "  peddlerd run --state <its directory> --listen <its address> --market <its directory>/place.json"
    );
    println!(
        "Customers need {} and one server's contact record.",
        path.display()
    );
    println!("Each place.json holds a secret key. market.json holds none.");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => run(&args[1..]),
        Some("recipient") => recipient(&args[1..]),
        Some("test-market") => test_market(&args[1..]),
        Some("version") => {
            println!(
                "peddlerd {} (wire protocol version {})",
                env!("CARGO_PKG_VERSION"),
                fsp_wire::PROTOCOL_VERSION
            );
            Ok(())
        }
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
