//! Payment from end to end: a Solana validator on this machine with the
//! payment program, a server that charges, and a client that pays it
//! with tickets drawn on a deposit. The server redeems the winners and
//! is paid in tokens.
//!
//! Skipped, with a note, where the Solana tools are missing: see
//! `fsp_chain::local`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use fsp_chain::build;
use fsp_chain::local::Validator;
use fsp_chain::{Keypair, Signer};
use fsp_wire::contact::ContactRecord;
use peddlerd::market::{Member, Place};
use peddlerd::payments::{Figures, PaymentOptions};
use peddlerd::server::{Options, Server, contact_record};
use peddlerd::state::State;
use speech::client::{Client, Market, State as ClientState, Totals};
use speech::socks::Socks;
use speech::wallet::{Settings, Wallet};

/// The price of a gibibyte: 1,024 base units a cell.
const PRICE: u64 = 1 << 30;
/// Cells of credit the server allows.
const CREDIT: u32 = 512;
/// What one ticket is worth: the whole allowance.
const TICKET: u64 = CREDIT as u64 * 1_024;

fn temp_dir(name: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).unwrap();
    std::env::temp_dir().join(format!("speech-{name}-{}", u64::from_le_bytes(nonce)))
}

/// Sends `size` bytes to whoever connects and says anything.
fn website(size: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            thread::spawn(move || {
                let mut byte = [0u8; 1];
                if conn.read(&mut byte).is_ok() {
                    let _ = conn.write_all(&vec![0x5A; size]);
                }
            });
        }
    });
    addr
}

struct Running<T> {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<T>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl<T: Clone> Running<T> {
    fn seen(&self) -> T {
        self.seen.lock().unwrap().clone()
    }

    fn wait_for(&self, what: &str, patience: Duration, wanted: impl Fn(&T) -> bool) -> T
    where
        T: std::fmt::Debug,
    {
        let start = Instant::now();
        loop {
            let seen = self.seen();
            if wanted(&seen) {
                return seen;
            }
            assert!(start.elapsed() < patience, "never {what}: {seen:?}");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl<T> Drop for Running<T> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A server that charges, with every ticket a winner so that the test
/// does not depend on luck.
fn charging_server(
    validator: &Validator,
    mint: fsp_chain::Address,
    peers: Vec<ContactRecord>,
) -> (Running<(u64, Figures)>, ContactRecord, fsp_chain::Address) {
    let dir = temp_dir("paid-server");
    let listen = "127.0.0.1:0".parse().unwrap();
    charging_server_in(validator, mint, dir, listen, peers, None)
}

/// As [`charging_server`], with its state directory and address chosen
/// by the caller, and a place in a test Market if it is given one.
fn charging_server_in(
    validator: &Validator,
    mint: fsp_chain::Address,
    dir: PathBuf,
    listen: SocketAddr,
    peers: Vec<ContactRecord>,
    market: Option<Place>,
) -> (Running<(u64, Figures)>, ContactRecord, fsp_chain::Address) {
    let state = State::open(&dir).unwrap();
    // The key the server is paid through must hold SOL before the server
    // starts, so the test makes it instead of leaving it to the server.
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).unwrap();
    std::fs::write(dir.join("recipient.key"), secret).unwrap();
    let recipient = Keypair::new_from_array(secret).pubkey();
    validator.rpc().airdrop(&recipient, 1_000_000_000).unwrap();

    let mut payments = PaymentOptions::new(validator.url.clone(), validator.program, mint, PRICE);
    payments.win_prob_min = u64::MAX;
    payments.credit_limit = CREDIT;
    payments.min_escrow = 5_000_000_000;
    // Tickets that expire soon, and receipts looked over often, so that
    // the test sees the receipts closed.
    payments.min_slots_to_decay = 20;
    payments.min_slots_to_expiry = 40;
    payments.receipts_every = Duration::from_secs(2);
    let options = Options {
        listen,
        bind: None,
        proxy: true,
        open_proxy: true,
        whitelist: vec![],
        open_proxy_ports: vec![],
        allow_private: true,
        slot: 0,
        payments: Some(payments),
        peers,
        market,
        member: None,
    };
    let mut server = Server::start(&state, &options).unwrap();
    let contact = *server.contact();
    let payout = server.payments().unwrap().payout();
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new((0, Figures::default())));
    let (flag, shared) = (stop.clone(), seen.clone());
    let thread = thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            server.step(Duration::from_millis(5)).unwrap();
            *shared.lock().unwrap() = (server.winners(), server.payments().unwrap().figures());
        }
        let _ = std::fs::remove_dir_all(&dir);
    });
    (
        Running {
            stop,
            seen,
            thread: Some(thread),
        },
        contact,
        payout,
    )
}

/// A client, with the wallet in `dir` if there is one.
fn client(
    chain: Vec<ContactRecord>,
    dir: Option<&PathBuf>,
) -> (Running<(ClientState, Totals)>, SocketAddr) {
    client_in(chain, dir, None)
}

/// As [`client`]. With a Market, the one server named is where the
/// chain begins and the rest are chosen.
fn client_in(
    chain: Vec<ContactRecord>,
    dir: Option<&PathBuf>,
    market: Option<Market>,
) -> (Running<(ClientState, Totals)>, SocketAddr) {
    let (socks, events, _) = Socks::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socks.address();
    let wallet = dir.map(|dir| Wallet::load(dir).unwrap().unwrap().for_client());
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new((ClientState::Disconnected, Totals::default())));
    let (flag, shared) = (stop.clone(), seen.clone());
    let thread = thread::spawn(move || {
        let _socks = socks;
        let mut client = Client::new(events);
        client.set_wallet(wallet);
        match market {
            Some(market) => client.connect_market(chain[0], market).unwrap(),
            None => client.connect_chain(chain).unwrap(),
        }
        while !flag.load(Ordering::Relaxed) {
            client.step(Duration::from_millis(5));
            *shared.lock().unwrap() = (client.state().clone(), client.totals());
        }
    });
    (
        Running {
            stop,
            seen,
            thread: Some(thread),
        },
        address,
    )
}

/// Fetches from the website through the proxy and returns how many bytes
/// arrived, or `None` if the proxy refused the connection.
fn fetch(proxy: SocketAddr, port: u16) -> Option<usize> {
    let mut conn = TcpStream::connect(proxy).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(40)))
        .unwrap();
    conn.write_all(&[5, 1, 0]).unwrap();
    let mut answer = [0u8; 2];
    conn.read_exact(&mut answer).unwrap();
    let mut request = vec![5, 1, 0, 3, 9];
    request.extend_from_slice(b"localhost");
    request.extend_from_slice(&port.to_be_bytes());
    conn.write_all(&request).unwrap();
    let mut reply = [0u8; 10];
    conn.read_exact(&mut reply).ok()?;
    if reply[1] != 0 {
        return None;
    }
    conn.write_all(b"G").unwrap();
    let mut got = Vec::new();
    let _ = conn.read_to_end(&mut got);
    Some(got.len())
}

#[test]
fn a_client_pays_a_server_that_charges() {
    // Short slots, so that the tickets expire while the test watches.
    let Some(validator) = Validator::start_fast() else {
        return;
    };
    let rpc = validator.rpc();
    let size = 3_000_000;
    let site = website(size);

    // A test token, held by a bank that hands it out.
    let bank = Keypair::new();
    rpc.airdrop(&bank.pubkey(), 10_000_000_000).unwrap();
    let mint = validator.new_mint(&bank).unwrap();
    let settings = Settings {
        rpc: validator.url.clone(),
        program: validator.program,
        mint,
    };

    // The customer sets up a wallet, is given SOL and 1,000 tokens, and
    // deposits 100 for tickets and 10 as the penalty escrow.
    let wallet_dir = temp_dir("paid-client");
    std::fs::create_dir_all(&wallet_dir).unwrap();
    let wallet = Wallet::setup(&wallet_dir, &settings).unwrap();
    rpc.airdrop(&wallet.owner(), 1_000_000_000).unwrap();
    rpc.run(
        &[
            build::create_associated_token_account(&bank.pubkey(), &wallet.owner(), &mint),
            build::mint_to(
                &mint,
                &build::associated_token_account(&wallet.owner(), &mint),
                &bank.pubkey(),
                1_000_000_000_000,
            ),
        ],
        &[&bank],
    )
    .unwrap();
    assert_eq!(wallet.standing().unwrap().deposit, None);
    wallet.deposit(100_000_000_000, 10_000_000_000).unwrap();
    let standing = wallet.standing().unwrap();
    assert_eq!(standing.tokens, 890_000_000_000);
    assert_eq!(standing.deposit.unwrap().fund, 100_000_000_000);

    let (server, contact, payout) = charging_server(&validator, mint, vec![]);
    assert_eq!(rpc.tokens(&payout).unwrap(), Some(0));

    // The paying customer is served.
    let (paying, socks) = client(vec![contact], Some(&wallet_dir));
    paying.wait_for("connected", Duration::from_secs(20), |(state, _)| {
        *state == ClientState::Connected
    });
    assert_eq!(fetch(socks, site.port()), Some(size));
    let (_, totals) = paying.seen();
    // 3 MB down is some 3,000 cells, at 512 cells a ticket, and one
    // ticket paid ahead.
    assert!((6..=10).contains(&totals.tickets), "{totals:?}");
    assert_eq!(totals.paid, totals.tickets * TICKET);

    // Every ticket wins here, and the server redeems them all.
    let (winners, figures) = server.wait_for(
        "redeemed every winner",
        Duration::from_secs(90),
        |(winners, figures)| *winners == totals.tickets && figures.redeemed == *winners,
    );
    assert_eq!((figures.waiting, figures.refused), (0, 0));
    let income = winners * TICKET;
    assert_eq!(rpc.tokens(&payout).unwrap(), Some(income));
    assert_eq!(
        wallet.standing().unwrap().deposit.unwrap().fund,
        100_000_000_000 - income
    );
    drop(paying);

    // A customer with no wallet is told why it cannot use this server.
    let (broke, _) = client(vec![contact], None);
    let (state, _) = broke.wait_for("refused", Duration::from_secs(20), |(state, _)| {
        matches!(state, ClientState::Unusable(_))
    });
    assert_eq!(
        state,
        ClientState::Unusable("the server charges, and this client has no wallet".into())
    );
    drop(broke);

    // A customer with a wallet and no deposit pays with tickets that
    // nothing backs. The server refuses the first of them.
    let empty_dir = temp_dir("paid-empty");
    std::fs::create_dir_all(&empty_dir).unwrap();
    Wallet::setup(&empty_dir, &settings).unwrap();
    let (unbacked, _) = client(vec![contact], Some(&empty_dir));
    let (state, _) = unbacked.wait_for("refused", Duration::from_secs(20), |(state, _)| {
        matches!(state, ClientState::Unusable(_))
    });
    assert!(
        matches!(&state, ClientState::Unusable(why) if why.contains("refused a ticket")),
        "{state:?}"
    );
    assert_eq!(server.seen().0, winners, "an unbacked ticket won nothing");

    // Once the tickets have expired, the server closes their receipts
    // and has back the SOL that kept them on the chain.
    let (_, figures) = server.wait_for(
        "closed every receipt",
        Duration::from_secs(120),
        |(_, figures)| figures.receipts_closed == winners,
    );
    assert_eq!((figures.receipts_open, figures.owed), (0, 0));

    // The customer asks for 40 tokens back, sees the request standing,
    // and thinks better of it. Completing one takes a day.
    wallet.request_withdrawal(40_000_000_000, 0).unwrap();
    let standing = wallet.standing().unwrap();
    let pending = standing.deposit.unwrap().record.pending.expect("a request");
    assert_eq!((pending.fund, pending.escrow), (40_000_000_000, 0));
    assert!(pending.unlock_slot > standing.slot + 200_000);
    assert!(
        wallet.complete_withdrawal().is_err(),
        "not before the wait is over"
    );
    wallet.cancel_withdrawal().unwrap();
    assert_eq!(
        wallet.standing().unwrap().deposit.unwrap().record.pending,
        None
    );

    // A chain of two servers that both charge: the first passes cells
    // on to the second, which connects to the site. The customer pays
    // each, the second with tickets that reach it through the first.
    let (far, far_contact, far_payout) = charging_server(&validator, mint, vec![]);
    let (near, near_contact, near_payout) = charging_server(&validator, mint, vec![far_contact]);
    let before = wallet.standing().unwrap().deposit.unwrap().fund;
    let (chained, socks) = client(vec![near_contact, far_contact], Some(&wallet_dir));
    chained.wait_for("connected", Duration::from_secs(30), |(state, _)| {
        *state == ClientState::Connected
    });
    let fetched = fetch(socks, site.port());
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        fetched,
        Some(size),
        "client {:?}; near {:?}; far {:?}",
        chained.seen(),
        near.seen(),
        far.seen()
    );
    let (_, totals) = chained.seen();
    assert!((12..=20).contains(&totals.tickets), "{totals:?}");
    let mut income = 0;
    for (seller, payout) in [(&near, near_payout), (&far, far_payout)] {
        let (winners, _) = seller.wait_for(
            "redeemed every winner",
            Duration::from_secs(90),
            |(winners, figures)| *winners >= 6 && figures.redeemed == *winners,
        );
        assert_eq!(rpc.tokens(&payout).unwrap(), Some(winners * TICKET));
        income += winners * TICKET;
    }
    assert_eq!(
        totals.paid, income,
        "each ticket reached the server it was for"
    );
    assert_eq!(
        wallet.standing().unwrap().deposit.unwrap().fund,
        before - income
    );
    drop(chained);
    drop((near, far));

    // A Market of servers that all charge. The customer names one,
    // finds two more by navigating, and pays all three. The servers it
    // only passed through on the way are owed too little to be paid.
    let description = peddlerd::market::new_description().unwrap();
    let sockets: Vec<std::net::UdpSocket> = (0..5)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    drop(sockets);
    let dirs: Vec<PathBuf> = (0..5).map(|_| temp_dir("paid-market")).collect();
    let members: Vec<Member> = dirs
        .iter()
        .zip(&addresses)
        .map(|(dir, address)| {
            let state = State::open(dir).unwrap();
            Member {
                continuity_secret: state.continuity_secret,
                record: contact_record(&state, *address, 0),
            }
        })
        .collect();
    let places = peddlerd::market::make(&description, &members).unwrap();
    let sellers: Vec<_> = places
        .into_iter()
        .zip(dirs)
        .zip(&addresses)
        .map(|((place, dir), address)| {
            charging_server_in(&validator, mint, dir, *address, vec![], Some(place))
        })
        .collect();
    let before = wallet.standing().unwrap().deposit.unwrap().fund;
    let market = Market {
        network: peddlerd::market::network(&description).unwrap(),
        chain: Arc::new(fsp_proto::medallion::TestHash(description.block_hash)),
    };
    let (chosen, socks) = client_in(vec![sellers[0].1], Some(&wallet_dir), Some(market));
    chosen.wait_for("connected", Duration::from_secs(60), |(state, _)| {
        *state == ClientState::Connected
    });
    let fetched = fetch(socks, site.port());
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(fetched, Some(size), "client {:?}", chosen.seen());
    let (_, totals) = chosen.seen();
    assert!((18..=30).contains(&totals.tickets), "{totals:?}");
    // Winners take a moment to reach the servers and be redeemed.
    let start = Instant::now();
    let income = loop {
        let seen: Vec<(u64, Figures)> = sellers.iter().map(|(s, _, _)| s.seen()).collect();
        let winners: u64 = seen.iter().map(|(w, _)| *w).sum();
        if winners == totals.tickets && seen.iter().all(|(w, f)| f.redeemed == *w) {
            let paid: Vec<u64> = seen.iter().map(|(w, _)| *w).filter(|w| *w > 0).collect();
            assert_eq!(paid.len(), 3, "three servers were paid: {seen:?}");
            assert!(paid.iter().all(|w| *w >= 6), "{seen:?}");
            assert!(seen[0].0 >= 6, "the server named is one of them: {seen:?}");
            for ((winners, _), (_, _, payout)) in seen.iter().zip(&sellers) {
                let held = rpc.tokens(payout).unwrap().unwrap_or(0);
                assert_eq!(held, winners * TICKET);
            }
            break winners * TICKET;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "never redeemed every winner: {seen:?}; {totals:?}"
        );
        thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(totals.paid, income);
    assert_eq!(
        wallet.standing().unwrap().deposit.unwrap().fund,
        before - income
    );
    drop(chosen);

    let _ = std::fs::remove_dir_all(&wallet_dir);
    let _ = std::fs::remove_dir_all(&empty_dir);
}
