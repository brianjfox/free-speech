//! Control program for the Free Speech server daemon.
//!
//! ```text
//! peddlerctl [--control <socket>] status | contact | pause | resume | quit
//! peddlerctl check
//! ```

use std::path::PathBuf;
use std::process::{Command, ExitCode};

use fsp_control::Value;

/// Where the system service's control socket is (see
/// `server/linux/packaging/peddlerd.service`).
const SERVICE_SOCKET: &str = "/run/peddlerd/control.sock";

const USAGE: &str = "\
usage: peddlerctl [--control <socket>] <command>

commands:
  status    what the server is doing
  contact   print the contact record customers connect with
  pause     take no new customers; those connected are served until they leave
  resume    take customers again
  quit      stop the server
  check     look at this machine's settings for anything that would keep
            it from serving well";

fn duration(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3_600 => format!("{} min", seconds / 60),
        3_600..86_400 => format!("{} h {} min", seconds / 3_600, seconds % 3_600 / 60),
        _ => format!("{} d {} h", seconds / 86_400, seconds % 86_400 / 3_600),
    }
}

fn megabytes(cells: u64) -> String {
    format!("{:.1} MB", cells as f64 * 1024.0 / 1e6)
}

fn print_status(s: &Value) {
    let n = |key: &str| s[key].as_u64().unwrap_or(0);
    let state = if s["paused"].as_bool().unwrap_or(false) {
        "paused (taking no new customers)"
    } else {
        "serving"
    };
    println!("peddlerd {}: {state}", s["version"].as_str().unwrap_or("?"));
    println!(
        "  listening on   {}",
        s["listening"].as_str().unwrap_or("?")
    );
    println!("  role           {}", s["roles"].as_str().unwrap_or("?"));
    println!("  up             {}", duration(n("uptime_seconds")));
    println!(
        "  customers      {} links, {} routes",
        n("links"),
        n("routes")
    );
    if s["member"].as_bool() == Some(true) {
        match s["market_address"].as_str() {
            Some(address) => println!(
                "  market         a member, at address {}; its table lists {} servers; {} links made for customers",
                &address[..16.min(address.len())],
                n("listed"),
                n("service_links")
            ),
            None => println!("  market         joining: no position yet"),
        }
        if let Some(table) = s["table"].as_array().filter(|t| !t.is_empty()) {
            let listed: Vec<&str> = table
                .iter()
                .filter_map(|a| a.as_str())
                .map(|a| &a[..16.min(a.len())])
                .collect();
            println!("  table          {}", listed.join(" "));
        }
    } else if let Some(address) = s["market_address"].as_str() {
        println!(
            "  market         a test Market, at address {}; {} links made for customers",
            &address[..16.min(address.len())],
            n("service_links")
        );
    }
    if n("peers") > 0 {
        println!("  links kept     {} of {} peers", n("peers_up"), n("peers"));
    }
    println!("  connections    {}", n("connections"));
    println!(
        "  carried        {} in, {} out",
        megabytes(n("cells_in")),
        megabytes(n("cells_out"))
    );
    if s["charging"].as_bool().unwrap_or(false) {
        let p = &s["payments"];
        let pn = |key: &str| p[key].as_u64().unwrap_or(0);
        println!(
            "  price          {} base units a gibibyte, in {}",
            pn("price"),
            p["mint"].as_str().unwrap_or("?")
        );
        println!(
            "  tickets        {} won: {} redeemed, {} waiting, {} refused",
            n("winning_tickets"),
            pn("tickets_redeemed"),
            pn("tickets_waiting"),
            pn("tickets_refused")
        );
        println!(
            "  paid into      {} (holds {} base units)",
            p["payout_account"].as_str().unwrap_or("?"),
            pn("balance")
        );
        println!(
            "  receipts       {} open, {} closed{}",
            pn("receipts_open"),
            pn("receipts_closed"),
            if pn("owed") > 0 {
                format!("; customers still owe {} base units", pn("owed"))
            } else {
                String::new()
            }
        );
        println!(
            "  fees paid by   {}",
            p["recipient"].as_str().unwrap_or("?")
        );
    } else {
        println!("  This server charges nothing.");
    }
    if s["staying_awake"].as_bool().unwrap_or(false) {
        println!("  Holding this machine out of idle sleep.");
    }
}

/// Runs a system tool and returns what it printed, if it ran.
fn output(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Looks at the machine. Returns the number of things found wrong.
fn check() -> u32 {
    if !cfg!(target_os = "macos") {
        println!("check: nothing is checked on this system yet.");
        return 0;
    }
    let mut problems = 0;
    let mut report = |good: bool, text: &str| {
        println!("  [{}] {text}", if good { "ok" } else { "!!" });
        if !good {
            problems += 1;
        }
    };

    // Idle sleep ends service without notice to any customer.
    match output("/usr/bin/pmset", &["-g"]) {
        Some(settings) => {
            let sleep = settings
                .lines()
                .find_map(|l| l.trim().strip_prefix("sleep "))
                .and_then(|v| v.split_whitespace().next().map(str::to_owned));
            match sleep.as_deref() {
                Some("0") => report(true, "This Mac does not sleep when idle."),
                Some(minutes) => report(
                    false,
                    &format!(
                        "This Mac sleeps after {minutes} idle minutes. Run the server with \
                         --stay-awake, or turn idle sleep off."
                    ),
                ),
                None => report(false, "Could not read the idle sleep setting."),
            }
        }
        None => report(false, "Could not run pmset to read the sleep settings."),
    }

    // A server on battery will not be a server for long.
    match output("/usr/bin/pmset", &["-g", "batt"]) {
        Some(power) if power.contains("AC Power") => report(true, "Running on mains power."),
        Some(power) if power.contains("Battery Power") => report(
            false,
            "Running on battery. Customers will be dropped when it runs out.",
        ),
        _ => report(false, "Could not tell what power this Mac is running on."),
    }

    // The firewall decides whether customers' packets arrive at all.
    match output(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
    ) {
        Some(state) if state.contains("disabled") || state.contains("State = 0") => {
            report(true, "The system firewall is off.")
        }
        Some(_) => report(
            false,
            "The system firewall is on. It must be told to admit peddlerd, or customers' \
             packets will be dropped. Customers cannot tell you this is happening.",
        ),
        None => report(false, "Could not read the system firewall's state."),
    }
    problems
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut socket: Option<PathBuf> = None;
    if args.first().map(String::as_str) == Some("--control") && args.len() >= 2 {
        socket = Some(args[1].clone().into());
        args.drain(..2);
    }
    let [command] = &args[..] else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    if command == "check" {
        return match check() {
            0 => ExitCode::SUCCESS,
            _ => ExitCode::FAILURE,
        };
    }
    if !["status", "contact", "pause", "resume", "quit"].contains(&command.as_str()) {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    }
    let Some(socket) = socket
        // A server installed as a system service keeps its socket here.
        .or_else(|| Some(PathBuf::from(SERVICE_SOCKET)).filter(|p| p.exists()))
        .or_else(|| fsp_control::default_dir("peddlerd").map(|d| d.join(fsp_control::SOCKET_NAME)))
    else {
        eprintln!("peddlerctl: no home directory; name the socket with --control");
        return ExitCode::FAILURE;
    };
    let answer = match fsp_control::command(&socket, command) {
        Ok(answer) => answer,
        Err(e) => {
            eprintln!(
                "peddlerctl: the server is not answering at {} ({e}). Is it running?",
                socket.display()
            );
            return ExitCode::FAILURE;
        }
    };
    if answer["ok"].as_bool() != Some(true) {
        eprintln!(
            "peddlerctl: {}",
            answer["error"].as_str().unwrap_or("the server refused")
        );
        return ExitCode::FAILURE;
    }
    match command.as_str() {
        "status" => print_status(&answer),
        "contact" => println!("{}", answer["contact"].as_str().unwrap_or("")),
        "pause" => println!("Paused. Customers already connected are still served."),
        "resume" => println!("Serving."),
        _ => println!("Stopping."),
    }
    ExitCode::SUCCESS
}
