//! The Free Speech client.
//!
//! ```text
//! speech run [--socks <127.0.0.1:port>] [--state <dir>] [--server <contact record>]
//! speech status | connect <contact record> | disconnect | quit
//! speech wallet [setup --rpc <url> --program <address> --mint <address>]
//! speech wallet deposit <fund> <escrow>
//! speech wallet withdraw <fund> <escrow> | cancel | complete
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use fsp_control::{ControlServer, Value, json};
use speech::bridge::Bridge;
use speech::chain_from_hex;
use speech::client::Client;
use speech::socks::Socks;
use speech::tun::TunHandle;
use speech::wallet::{Settings, Wallet};

const USAGE: &str = "\
usage: speech run [options]        run the client
       speech [--state <dir>] <command>, where <command> is one of
       speech status               what the client is doing
       speech connect <record>     use the server with this contact record
       speech disconnect           stop using the server
       speech quit                 stop the client
       speech wallet               how the wallet stands
       speech wallet setup --rpc <url> --program <address> --mint <address>
                                   make the wallet, or point it elsewhere
       speech wallet deposit <fund> <escrow>
                                   move tokens from the wallet into its
                                   deposit, in the token's base units
       speech wallet withdraw <fund> <escrow>
                                   ask to take tokens back out. The
                                   program makes you wait about a day
       speech wallet withdraw cancel | complete
                                   take the request back, or finish it
                                   once the wait is over

options for run:
  --socks <addr:port>   where programs connect (default 127.0.0.1:1080)
  --tun                 also carry packets: make a network interface that
                        answers DNS at 198.18.0.1 and carries TLS
                        connections to the names it resolves. Needs root.
                        Point the system's resolver at 198.18.0.1 to use it
  --tun-all             as --tun, and also carry a TLS connection made to
                        an address, under the server name in its
                        greeting. For use with the default route pointed
                        at the interface, which is left to you, as is
                        keeping the route to the server out of it
  --tun-name <name>     the interface's name (default: the system's choice)
  --no-tls-check        with --tun, carry connections that are not TLS
  --state <dir>         where the client keeps its settings
  --server <record>     the server to use, by its contact record. Several
                        records separated by commas make a chain: the
                        client connects to the first, each must keep a
                        link to the next (peddlerd --peer), and the last
                        is the proxy. The same goes for connect
  --market <file>       choose the chain from a test Market, described by
                        this file (market.json from peddlerd test-market).
                        The one server named is then only where the chain
                        begins: the two after it are found by navigating
                        to random points in the Market
  --market-node <url>   choose the chain from the Market that servers
                        have formed for themselves (peddlerd --found and
                        --join). The URL is a Solana node of the cluster
                        the Market keeps time by: the client takes the
                        slot and the block hashes from it, and checks
                        every server's Medallions against them

This client is a local SOCKS5 proxy to one server you name. It is not the
private client the project is building: the server you name sees both who
you are and where you connect. Only programs set to use the proxy use it.";

const SERVER_FILE: &str = "server";

fn socket_path(state: &Path) -> PathBuf {
    state.join(fsp_control::SOCKET_NAME)
}

fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

fn status(client: &Client, socks: &Socks, tunnel: Option<&TunHandle>, started: Instant) -> Value {
    let totals = client.totals();
    // Counts only. What was not carried, by name, stays in memory.
    let tunnel = tunnel.map(|t| {
        let c = t.counters();
        json!({
            "interface": t.name,
            "flows_opened": c.flows_opened,
            "dns_answered": c.dns_answered,
            "not_tls": c.not_tls,
            "tls_check": c.tls_check,
            "udp": c.udp,
            "quic": c.quic,
            "no_host_name": c.no_host_name,
            "refused": c.refused,
            "failed": c.failed,
        })
    });
    json!({
        "tunnel": tunnel,
        "ok": true,
        "program": "speech",
        "version": env!("CARGO_PKG_VERSION"),
        "state": client.state().name(),
        "detail": client.state().detail(),
        "server": client.server_address().map(|a| a.to_string()),
        "socks": socks.address().to_string(),
        "uptime_seconds": started.elapsed().as_secs(),
        "connections": client.streams(),
        "carried": totals.carried,
        "refused": totals.refused,
        "bytes_up": totals.bytes_up,
        "bytes_down": totals.bytes_down,
        "tickets": totals.tickets,
        "paid": totals.paid,
        // Times the system had no room for a datagram, and datagrams
        // given up for it.
        "send_waits": fsp_link::direct::send_pressure().0,
        "send_drops": fsp_link::direct::send_pressure().1,
        // One server and no chain: the server sees both ends.
        "hops": client.hops(),
        "from_market": client.from_market(),
        "test_market": client.test_market(),
        "chains_built": client.chains_built(),
        "seats": client.seats().map(|seats| seats.map(|a| fsp_control::hex(&a[..8]))),
        "private": false,
    })
}

fn run(args: &[String]) -> Result<(), String> {
    let mut socks_addr: SocketAddr = "127.0.0.1:1080".parse().expect("literal");
    let mut state_dir: Option<PathBuf> = None;
    let mut server = None;
    let mut market = None;
    let mut tun = false;
    let mut tun_name: Option<String> = None;
    let mut require_tls = true;
    let mut carry_addresses = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--socks" => socks_addr = value()?.parse().map_err(|_| "bad --socks address")?,
            "--state" => state_dir = Some(value()?.into()),
            "--tun" => tun = true,
            "--tun-name" => tun_name = Some(value()?.clone()),
            "--tun-all" => {
                tun = true;
                carry_addresses = true;
            }
            "--no-tls-check" => require_tls = false,
            "--server" => {
                server = Some(chain_from_hex(value()?).ok_or("that is not a contact record")?);
            }
            "--market" => {
                let path = value()?;
                let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
                market = Some(
                    speech::market_from_json(&text)
                        .ok_or(format!("{path} does not describe a test Market"))?,
                );
            }
            "--market-node" => market = Some(speech::market_on(value()?)),
            other => return Err(format!("unknown option {other}")),
        }
    }
    let state_dir = state_dir
        .or_else(|| fsp_control::default_dir("speech"))
        .ok_or("--state is required")?;
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("{}: {e}", state_dir.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
    }
    let server_file = state_dir.join(SERVER_FILE);
    // With no server named, use the one used last.
    let server = server.or_else(|| {
        std::fs::read_to_string(&server_file)
            .ok()
            .and_then(|s| chain_from_hex(&s))
    });

    let (socks, events, local) =
        Socks::listen(socks_addr).map_err(|e| format!("{socks_addr}: {e}"))?;
    let tunnel = if tun {
        let mut seed = [0u8; 8];
        getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
        let config = fsp_tunnel::Config {
            require_tls,
            // For when the default route points into the tunnel, which
            // is left to whoever starts the client.
            sni_for_unmapped: carry_addresses,
            // The interface has no IPv6 address, so an application given
            // an IPv6 answer would try it and wait for it to fail.
            answer_aaaa: false,
            random_seed: u64::from_le_bytes(seed),
            ..fsp_tunnel::Config::default()
        };
        let mtu = config.mtu as u16;
        let bridge = Bridge::new(config, local).map_err(|e| e.to_string())?;
        let handle = speech::tun::start(bridge, tun_name.as_deref(), mtu)
            .map_err(|e| format!("could not make the tunnel interface: {e}"))?;
        eprintln!(
            "speech: packet tunnel on {}; DNS at 198.18.0.1",
            handle.name
        );
        Some(handle)
    } else {
        drop(local);
        None
    };
    let mut control = ControlServer::bind(&socket_path(&state_dir))
        .map_err(|e| format!("{}: {e}", socket_path(&state_dir).display()))?;
    let mut client = Client::new(events);
    if let Some(wallet) = Wallet::load(&state_dir)? {
        eprintln!("speech: paying from the deposit of {}", wallet.ticket_key());
        client.set_wallet(Some(wallet.for_client()));
    }
    // With a Market, the one server named is where the chain begins.
    let connect = move |client: &mut Client, chain: Vec<fsp_wire::contact::ContactRecord>| match (
        &market,
        &chain[..],
    ) {
        (Some(market), [guard]) => client.connect_market(*guard, market.clone()),
        (Some(_), _) => Err("with a Market, name one server: the rest are chosen"),
        (None, _) => client.connect_chain(chain),
    };
    if let Some(record) = server {
        connect(&mut client, record)?;
    }
    eprintln!(
        "speech {}: SOCKS5 proxy on {}",
        env!("CARGO_PKG_VERSION"),
        socks.address()
    );

    let started = Instant::now();
    let mut quit = false;
    while !quit {
        client.step(Duration::from_millis(20));
        control.poll(&mut |request| match request["command"].as_str() {
            Some("status") => status(&client, &socks, tunnel.as_ref(), started),
            Some("connect") => {
                let Some(hex) = request["contact"].as_str() else {
                    return fsp_control::error("connect needs a contact record");
                };
                let Some(record) = chain_from_hex(hex) else {
                    return fsp_control::error("that is not a contact record");
                };
                match connect(&mut client, record) {
                    Ok(()) => {
                        // Remembered for the next start. Failing to
                        // remember is not failing to connect.
                        let _ = std::fs::write(&server_file, hex.trim());
                        fsp_control::ok()
                    }
                    Err(why) => fsp_control::error(why),
                }
            }
            Some("disconnect") => {
                client.disconnect();
                let _ = std::fs::remove_file(&server_file);
                fsp_control::ok()
            }
            Some("quit") => {
                quit = true;
                fsp_control::ok()
            }
            _ => fsp_control::error("unknown command"),
        });
    }
    Ok(())
}

/// The wallet commands. They work on the state directory and the chain,
/// not through the running client, which reads the wallet when it starts.
fn wallet(dir: &Path, args: &[String]) -> Result<(), String> {
    let not_set_up = "there is no wallet yet. Make one with: speech wallet setup";
    match args {
        [] => {
            let wallet = Wallet::load(dir)?.ok_or(not_set_up)?;
            let standing = wallet.standing()?;
            println!("wallet");
            println!("  node          {}", wallet.settings.rpc);
            println!("  program       {}", wallet.settings.program);
            println!("  token         {}", wallet.settings.mint);
            println!(
                "  owner         {} ({:.4} SOL)",
                standing.owner,
                standing.lamports as f64 / 1e9
            );
            println!(
                "  tokens        {} base units, in {}",
                standing.tokens, standing.purse
            );
            match standing.deposit {
                Some(deposit) => {
                    println!(
                        "  deposit       {} in the ticket fund, {} in the penalty escrow",
                        deposit.fund, deposit.escrow
                    );
                    if deposit.record.claims > 0 {
                        println!(
                            "  OWED          {} to sellers whose winning tickets the fund could not pay",
                            deposit.record.claims
                        );
                    }
                    if let Some(pending) = deposit.record.pending {
                        // A slot is about 0.4 seconds.
                        let wait = pending.unlock_slot.saturating_sub(standing.slot) * 2 / 5;
                        println!(
                            "  withdrawing   up to {} from the fund and {} from the escrow, {}",
                            pending.fund,
                            pending.escrow,
                            if wait == 0 {
                                "ready: speech wallet withdraw complete".to_owned()
                            } else {
                                format!("in about {} h {} min", wait / 3600, wait % 3600 / 60)
                            }
                        );
                    }
                }
                None => println!("  deposit       none. Make one with: speech wallet deposit"),
            }
            println!("  ticket key    {}", wallet.ticket_key());
            Ok(())
        }
        [c, rest @ ..] if c == "setup" => {
            let (mut rpc, mut program, mut mint) = (None, None, None);
            let mut it = rest.iter();
            while let Some(arg) = it.next() {
                let value = it.next().ok_or(format!("{arg} needs a value"))?;
                match arg.as_str() {
                    "--rpc" => rpc = Some(value.clone()),
                    "--program" => program = Some(value.parse().map_err(|_| "bad --program")?),
                    "--mint" => mint = Some(value.parse().map_err(|_| "bad --mint")?),
                    other => return Err(format!("unknown option {other}")),
                }
            }
            let (Some(rpc), Some(program), Some(mint)) = (rpc, program, mint) else {
                return Err("setup needs all of --rpc, --program, and --mint".into());
            };
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let wallet = Wallet::setup(dir, &Settings { rpc, program, mint })?;
            println!(
                "The wallet's address is {}. It needs SOL for fees, and tokens to deposit.",
                wallet.owner()
            );
            Ok(())
        }
        [c, fund, escrow] if c == "deposit" => {
            let wallet = Wallet::load(dir)?.ok_or(not_set_up)?;
            let amount = |s: &String| {
                s.parse::<u64>()
                    .map_err(|_| format!("{s} is not an amount"))
            };
            wallet.deposit(amount(fund)?, amount(escrow)?)?;
            println!("Deposited.");
            Ok(())
        }
        [c, what] if c == "withdraw" && what == "cancel" => {
            Wallet::load(dir)?.ok_or(not_set_up)?.cancel_withdrawal()?;
            println!("The request to withdraw is canceled.");
            Ok(())
        }
        [c, what] if c == "withdraw" && what == "complete" => {
            Wallet::load(dir)?
                .ok_or(not_set_up)?
                .complete_withdrawal()?;
            println!("Withdrawn.");
            Ok(())
        }
        [c, fund, escrow] if c == "withdraw" => {
            let wallet = Wallet::load(dir)?.ok_or(not_set_up)?;
            let amount = |s: &String| {
                s.parse::<u64>()
                    .map_err(|_| format!("{s} is not an amount"))
            };
            wallet.request_withdrawal(amount(fund)?, amount(escrow)?)?;
            println!(
                "Asked. The tokens can be taken out in about a day, with: speech wallet withdraw complete"
            );
            Ok(())
        }
        _ => Err(USAGE.to_owned()),
    }
}

fn control(args: &[String]) -> Result<(), String> {
    let (state_dir, args) = match args {
        [flag, dir, rest @ ..] if flag == "--state" => (Some(PathBuf::from(dir)), rest),
        _ => (None, args),
    };
    if args.first().is_some_and(|c| c == "wallet") {
        let dir = state_dir
            .or_else(|| fsp_control::default_dir("speech"))
            .ok_or("no home directory")?;
        return wallet(&dir, &args[1..]);
    }
    let request = match args {
        [c] if ["status", "disconnect", "quit"].contains(&c.as_str()) => json!({ "command": c }),
        [c, record] if c == "connect" => json!({ "command": "connect", "contact": record }),
        _ => return Err(USAGE.to_owned()),
    };
    let socket = state_dir
        .or_else(|| fsp_control::default_dir("speech"))
        .map(|d| socket_path(&d))
        .ok_or("no home directory")?;
    let answer = fsp_control::call(&socket, &request, Duration::from_secs(3))
        .map_err(|e| format!("the client is not answering ({e}). Start it with: speech run"))?;
    if answer["ok"].as_bool() != Some(true) {
        return Err(answer["error"].as_str().unwrap_or("refused").to_owned());
    }
    match args[0].as_str() {
        "status" => {
            let n = |key: &str| answer[key].as_u64().unwrap_or(0);
            println!(
                "speech {}: {}",
                answer["version"].as_str().unwrap_or("?"),
                answer["state"].as_str().unwrap_or("?")
            );
            if let Some(detail) = answer["detail"].as_str() {
                println!("  {detail}");
            }
            if let Some(server) = answer["server"].as_str() {
                println!("  server        {server}");
            }
            if let Some(name) = answer["tunnel"]["interface"].as_str() {
                let t = |key: &str| answer["tunnel"][key].as_u64().unwrap_or(0);
                println!(
                    "  tunnel        {name}: {} connections carried, {} names answered",
                    t("flows_opened"),
                    t("dns_answered")
                );
                println!(
                    "  not carried   {} not TLS, {} failed a TLS check, {} UDP, {} QUIC, {} without a name, {} refused, {} failed",
                    t("not_tls"),
                    t("tls_check"),
                    t("udp"),
                    t("quic"),
                    t("no_host_name"),
                    t("refused"),
                    t("failed")
                );
            }
            println!(
                "  proxy         socks5h://{}",
                answer["socks"].as_str().unwrap_or("?")
            );
            println!(
                "  connections   {} open, {} carried, {} refused",
                n("connections"),
                n("carried"),
                n("refused")
            );
            println!(
                "  data          {} up, {} down",
                megabytes(n("bytes_up")),
                megabytes(n("bytes_down"))
            );
            if n("tickets") > 0 {
                println!(
                    "  paid          {} tickets, worth {} base units on average in all",
                    n("tickets"),
                    n("paid")
                );
            }
            if n("send_waits") > 0 {
                println!(
                    "  sending       waited {} times for room to send, gave up on {} packets",
                    n("send_waits"),
                    n("send_drops")
                );
            }
            if answer["from_market"].as_bool() == Some(true) {
                if let Some(seats) = answer["seats"].as_array() {
                    let names: Vec<&str> = seats.iter().filter_map(Value::as_str).collect();
                    println!("  chain         {}", names.join(" > "));
                }
                if answer["test_market"].as_bool() == Some(true) {
                    println!(
                        "  A chain of 3 servers: the one you named, and two chosen at random from a test Market. No one of them sees both who you are and where you connect. A test Market's members are placed by whoever set it up, so this shows the mechanism and promises nothing."
                    );
                } else {
                    println!(
                        "  A chain of 3 servers: the one you named, and two chosen at random from the Market its servers have formed. No one of them sees both who you are and where you connect. The servers do not yet check one another as the design requires, so servers that work together could put themselves on your chain. Treat this as a test."
                    );
                }
            } else if n("hops") > 1 {
                println!(
                    "  A chain of {} servers that you named. No one of them sees both who you are and where you connect, which protects you only if different people run them.",
                    n("hops")
                );
            } else {
                println!(
                    "  Not private: one server, no chain. The server sees who you are and where you connect."
                );
            }
        }
        "connect" => println!("Connecting."),
        "disconnect" => println!("Disconnected."),
        _ => println!("Stopping."),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => run(&args[1..]),
        Some("version") => {
            println!("speech {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some(_) => control(&args),
        None => Err(USAGE.to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
