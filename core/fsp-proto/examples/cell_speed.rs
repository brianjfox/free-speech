//! Measures relay-cell processing on one core (server plan WP 0.3).
//!
//! Run with `cargo run --release -p fsp-proto --example cell_speed`.
//!
//! The 1 Gbit/s forwarding target is about 122,000 cells per second in
//! each direction at each hop.

use std::time::Instant;

use fsp_proto::crypto::handshake::SessionKeys;
use fsp_proto::crypto::relay::{CustomerRoute, Inbound, SellerRoute};
use fsp_wire::payload::PAYLOAD_LEN;

fn keys(n: u8) -> SessionKeys {
    SessionKeys {
        forward_transit: [n; 32],
        forward_end: [n + 1; 32],
        backward_transit: [n + 2; 32],
        backward_end: [n + 3; 32],
        ratchet: [n + 4; 32],
    }
}

fn report(what: &str, cells: usize, seconds: f64) {
    let rate = cells as f64 / seconds;
    println!(
        "{what:<44} {:>10.0} cells/s  {:>7.0} Mbit/s",
        rate,
        rate * 1024.0 * 8.0 / 1e6
    );
}

fn main() {
    const CELLS: usize = 200_000;
    let payload = [0x33u8; PAYLOAD_LEN];

    // A middle seller forwarding: one layer removed and one failed attempt
    // to open, per cell. The customer's work is done outside the timer.
    let mut customer = CustomerRoute::new();
    customer.push(&keys(0));
    customer.push(&keys(10));
    let mut seller = SellerRoute::new(&keys(0));
    let mut bodies: Vec<_> = (0..CELLS)
        .map(|_| customer.seal(1, &payload).unwrap())
        .collect();
    let start = Instant::now();
    let mut forwarded = 0;
    for body in bodies.iter_mut() {
        if let Inbound::Forward = seller.from_customer(body) {
            forwarded += 1;
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    assert_eq!(forwarded, CELLS);
    report("middle seller, away from customer", CELLS, elapsed);

    // A middle seller passing cells toward the customer: one layer added.
    let mut seller = SellerRoute::new(&keys(0));
    let start = Instant::now();
    for body in bodies.iter_mut() {
        seller.toward_customer(body);
    }
    report(
        "middle seller, toward customer",
        CELLS,
        start.elapsed().as_secs_f64(),
    );

    // The last seller: one layer removed and a successful open.
    let mut customer = CustomerRoute::new();
    customer.push(&keys(0));
    let mut seller = SellerRoute::new(&keys(0));
    let mut bodies: Vec<_> = (0..CELLS)
        .map(|_| customer.seal(0, &payload).unwrap())
        .collect();
    let start = Instant::now();
    let mut mine = 0;
    for body in bodies.iter_mut() {
        if let Inbound::Mine(_) = seller.from_customer(body) {
            mine += 1;
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    assert_eq!(mine, CELLS);
    report("last seller, cell addressed to it", CELLS, elapsed);

    // The last seller originating cells.
    let start = Instant::now();
    for body in bodies.iter_mut() {
        *body = seller.originate(&payload);
    }
    report(
        "last seller, originating",
        CELLS,
        start.elapsed().as_secs_f64(),
    );

    // The customer, three hops: seal for the last, and open from the last.
    let mut customer = CustomerRoute::new();
    for n in [0, 10, 20] {
        customer.push(&keys(n));
    }
    let start = Instant::now();
    for body in bodies.iter_mut() {
        *body = customer.seal(2, &payload).unwrap();
    }
    report(
        "customer, sealing for the third seller",
        CELLS,
        start.elapsed().as_secs_f64(),
    );
}
