//! Direct connection between two processes.
//!
//! ```text
//! cargo run -p fsp-link --example direct -- listen 127.0.0.1:0
//! cargo run -p fsp-link --example direct -- connect <contact record in hex> [cells]
//! ```
//!
//! `listen` prints a 171-byte contact record in hexadecimal and then echoes
//! every message it receives. `connect` takes that record and nothing else,
//! sends cells of 1,024 bytes, and checks that each comes back unchanged and
//! in order.
//!
//! The record's continuity key and signature are zero. Signing is outside
//! this trial.

use std::error::Error;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use fsp_link::direct::{Certificate, Dialer, LinkEvent, Listener, random_knock};
use fsp_wire::contact::{CONTACT_LEN, ContactRecord};

const CELL: usize = 1024;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["listen", addr] => listen(addr.parse()?),
        ["connect", record] => connect(record, 1000),
        ["connect", record, cells] => connect(record, cells.parse()?),
        _ => Err("usage: direct listen <ip:port> | direct connect <record hex> [cells]".into()),
    }
}

fn listen(addr: SocketAddr) -> Result<(), Box<dyn Error>> {
    let mut listener = Listener::bind(addr, Certificate::generate()?, random_knock()?)?;
    let local = listener.local_addr();
    let address = match local.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    let record = ContactRecord {
        continuity_key: [0; 32],
        address,
        port: local.port(),
        fingerprint: listener.fingerprint(),
        knock: listener.knock(),
        issued: 0,
        signature: [0; 64],
    };
    println!("{}", to_hex(&record.encode()));
    eprintln!("listening on {local}");
    loop {
        for event in listener.step(Duration::from_millis(20))? {
            match event {
                LinkEvent::Opened(id) => eprintln!("{id:?} opened"),
                LinkEvent::Closed(id) => eprintln!("{id:?} closed"),
                LinkEvent::Message(id, data) => {
                    // The client waits for each echo before sending far
                    // ahead, so the buffer has room.
                    if !listener.send(id, &data)? {
                        eprintln!("{id:?}: send buffer full, echo dropped");
                    }
                }
            }
        }
    }
}

fn connect(record_hex: &str, cells: u32) -> Result<(), Box<dyn Error>> {
    let bytes: [u8; CONTACT_LEN] = from_hex(record_hex)?
        .try_into()
        .map_err(|_| "a contact record is 171 bytes")?;
    let record = ContactRecord::decode(&bytes).map_err(|e| format!("bad record: {e:?}"))?;
    let v6 = Ipv6Addr::from(record.address);
    let ip = v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4);
    let server = SocketAddr::new(ip, record.port);

    let start = Instant::now();
    let mut dialer = Dialer::connect(server, record.fingerprint, record.knock)?;
    while !dialer.is_open() {
        if start.elapsed() > Duration::from_secs(10) {
            return Err("the link did not open within 10 seconds".into());
        }
        dialer.step(Duration::from_millis(5))?;
    }
    eprintln!("link to {server} open after {:?}", start.elapsed());

    // Keep at most 64 cells unanswered so the echoing end never fills up.
    let (mut sent, mut received) = (0u32, 0u32);
    let begin = Instant::now();
    while received < cells {
        while sent < cells && sent - received < 64 && dialer.send(&cell(sent))? {
            sent += 1;
        }
        for event in dialer.step(Duration::from_millis(5))? {
            match event {
                LinkEvent::Message(_, data) => {
                    if data != cell(received) {
                        return Err(format!("cell {received} came back wrong").into());
                    }
                    received += 1;
                }
                LinkEvent::Closed(_) => return Err("the link closed early".into()),
                LinkEvent::Opened(_) => {}
            }
        }
        if begin.elapsed() > Duration::from_secs(60) {
            return Err(format!("stalled after {received} cells").into());
        }
    }
    println!(
        "{cells} cells of {CELL} bytes echoed in order in {:?}",
        begin.elapsed()
    );
    Ok(())
}

fn cell(seq: u32) -> Vec<u8> {
    let mut out = vec![0u8; CELL];
    out[..4].copy_from_slice(&seq.to_le_bytes());
    for (i, byte) in out.iter_mut().enumerate().skip(4) {
        *byte = (seq.wrapping_mul(31).wrapping_add(i as u32) % 251) as u8;
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err("hexadecimal text has an even number of digits".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(Into::into))
        .collect()
}
