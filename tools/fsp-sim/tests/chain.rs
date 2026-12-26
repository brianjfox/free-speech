//! A customer, three sellers, and an echoing internet, in one process.

use fsp_customer::{Customer, Error, Event, TicketTerms};
use fsp_proto::crypto::keys::verify;
use fsp_proto::entropy::TestEntropy;
use fsp_seller::{DepositView, close};
use fsp_sim::{Network, NodeId, PROGRAM, SellerIdentity, Terms, Verdict};
use fsp_wire::cell::{CellKind, KeyType};
use fsp_wire::command::Command;
use fsp_wire::hash::Sha2;
use fsp_wire::message::{EndReason, ErrorCode, Message, Target};

struct World {
    net: Network,
    customer: NodeId,
    sellers: Vec<NodeId>,
    ids: Vec<SellerIdentity>,
    guard_link: u32,
}

/// A customer linked to the first of `n` sellers, each linked to the next.
fn world_with(terms: &[Terms], deposits: fn() -> Box<dyn DepositView>) -> World {
    let mut net = Network::new();
    let customer = net.add_customer(Customer::new(
        [0xC0; 32],
        Box::new(TestEntropy::new(b"customer")),
    ));
    let ids: Vec<SellerIdentity> = terms
        .iter()
        .enumerate()
        .map(|(i, t)| SellerIdentity::new(&format!("s{i}"), *t))
        .collect();
    let sellers: Vec<NodeId> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| net.add_seller(id.build_with(&format!("s{i}"), deposits())))
        .collect();
    let (guard_link, _) = net.link(customer, sellers[0]);
    for i in 1..sellers.len() {
        let (near, _) = net.link(sellers[i - 1], sellers[i]);
        let address = ids[i].address;
        net.seller(sellers[i - 1]).set_target(address, near);
    }
    for &s in &sellers {
        net.seller(s).set_slot(1_000);
    }
    World {
        net,
        customer,
        sellers,
        ids,
        guard_link,
    }
}

fn world(n: usize) -> World {
    world_with(&vec![Terms::default(); n], || {
        Box::new(fsp_seller::AcceptAll)
    })
}

impl World {
    /// Opens a route through the first `hops` sellers.
    fn chain(&mut self, hops: usize) -> u32 {
        let key = self.ids[0].continuity_key;
        let route = self
            .net
            .customer(self.customer)
            .open_route(self.guard_link, &key, KeyType::Continuity)
            .unwrap();
        self.net.run();
        for i in 1..hops {
            let (address, key) = (self.ids[i].address, self.ids[i].medallion_key);
            self.net
                .customer(self.customer)
                .extend(route, Target::Address(address), &key, KeyType::Medallion)
                .unwrap();
            self.net.run();
        }
        assert_eq!(self.net.customer(self.customer).hops(route), hops);
        route
    }

    fn events(&mut self) -> Vec<Event> {
        self.net.take_events(self.customer)
    }

    fn c(&mut self) -> &mut Customer {
        self.net.customer(self.customer)
    }

    /// Sends `data` on a stream and returns what comes back, granting
    /// credit as a real client would.
    fn echo(&mut self, route: u32, stream: u16, data: &[u8]) -> Vec<u8> {
        let mut back = Vec::new();
        let mut sent = 0;
        let mut idle = 0;
        while back.len() < data.len() && idle < 3 {
            let end = (sent + 50 * 997).min(data.len());
            let taken = self
                .c()
                .stream_send(route, stream, &data[sent..end])
                .unwrap();
            sent += taken;
            self.net.run();
            let mut progress = taken > 0;
            for e in self.events() {
                match e {
                    Event::StreamData {
                        stream: s, data, ..
                    } if s == stream => {
                        back.extend_from_slice(&data);
                        self.c().stream_flushed(route, stream, 1);
                        progress = true;
                    }
                    Event::StreamWritable { .. } => progress = true,
                    other => panic!("unexpected {other:?}"),
                }
            }
            self.net.run();
            idle = if progress { 0 } else { idle + 1 };
        }
        back
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

#[test]
fn one_seller_services_probe_and_stream() {
    let mut w = world(1);
    let route = w.chain(1);
    assert_eq!(
        w.events(),
        vec![Event::Extended { route, hops: 1 }],
        "the commitments that follow the session are kept, not reported"
    );
    assert_eq!(w.c().commitments(route, 0), 31);

    w.c().send(route, 0, &Message::ServicesGet).unwrap();
    let probe = w.c().probe(route, 0).unwrap();
    w.net.run();
    let events = w.events();
    assert_eq!(events.len(), 2);
    match &events[0] {
        Event::Message {
            hop: 0, message, ..
        } => match &**message {
            Message::Services(d) => {
                assert_eq!(*d, w.ids[0].descriptor);
                let digest = d.signing_digest::<Sha2>().unwrap();
                assert!(verify(&w.ids[0].medallion_key, &digest, &d.signature));
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
    assert_eq!(
        events[1],
        Event::Message {
            route,
            hop: 0,
            message: Box::new(Message::Probed(probe))
        }
    );

    let stream = w.c().begin(route, "example.com", 443).unwrap();
    w.net.run();
    assert_eq!(w.events(), vec![Event::StreamConnected { route, stream }]);
    let data = pattern(5_000);
    assert_eq!(w.echo(route, stream, &data), data);
}

#[test]
fn three_sellers_carry_a_megabyte_each_way() {
    let mut w = world(3);
    let route = w.chain(3);
    w.events();
    let stream = w.c().begin(route, "example.com", 443).unwrap();
    w.net.run();
    assert_eq!(w.events(), vec![Event::StreamConnected { route, stream }]);

    // Far more than one window, so credit must flow in both directions.
    let data = pattern(1 << 20);
    let back = w.echo(route, stream, &data);
    assert_eq!(back.len(), data.len());
    assert!(back == data);

    // Every seller can still be reached individually.
    for hop in 0..3 {
        let probe = w.c().probe(route, hop).unwrap();
        w.net.run();
        assert_eq!(
            w.events(),
            vec![Event::Message {
                route,
                hop,
                message: Box::new(Message::Probed(probe))
            }]
        );
    }

    w.c().stream_end(route, stream).unwrap();
    w.c().close_route(route);
    w.net.run();
    for &s in &w.sellers.clone() {
        assert_eq!(w.net.seller(s).route_count(), 0);
    }
}

#[test]
fn several_streams_share_a_route() {
    let mut w = world(2);
    let route = w.chain(2);
    w.events();
    let a = w.c().begin(route, "a.example", 443).unwrap();
    let b = w.c().begin(route, "b.example", 8443).unwrap();
    let missing = w.c().begin(route, "nowhere.invalid", 443).unwrap();
    w.net.run();
    assert_eq!(
        w.events(),
        vec![
            Event::StreamConnected { route, stream: a },
            Event::StreamConnected { route, stream: b },
            Event::StreamEnded {
                route,
                stream: missing,
                reason: EndReason::NotFound
            },
        ]
    );
    assert_eq!(w.echo(route, a, b"first"), b"first");
    assert_eq!(w.echo(route, b, b"second"), b"second");
    assert_eq!(
        w.c().stream_send(route, missing, b"x"),
        Err(Error::NoSuchStream)
    );
}

#[test]
fn a_seller_that_is_not_who_the_customer_asked_for_is_detected() {
    let mut w = world(2);
    let route = w.chain(1);
    w.events();
    // The customer extends to the second seller's address but expects a
    // key that seller does not hold.
    let address = w.ids[1].address;
    let wrong = SellerIdentity::new("impostor", Terms::default()).medallion_key;
    w.c()
        .extend(route, Target::Address(address), &wrong, KeyType::Medallion)
        .unwrap();
    w.net.run();
    assert_eq!(
        w.events(),
        vec![Event::Closed {
            route,
            reason: None,
            broken: true
        }]
    );
    let first = w.sellers[0];
    assert_eq!(w.net.seller(first).route_count(), 0);
}

#[test]
fn extending_to_an_unknown_address_is_an_error_and_the_route_survives() {
    let mut w = world(2);
    let route = w.chain(1);
    w.events();
    let key = w.ids[1].medallion_key;
    w.c()
        .extend(route, Target::Address([0xEE; 32]), &key, KeyType::Medallion)
        .unwrap();
    w.net.run();
    assert_eq!(
        w.events(),
        vec![Event::Message {
            route,
            hop: 0,
            message: Box::new(Message::Error {
                command: Command::Extend.code(),
                code: ErrorCode::NoSuchTarget
            })
        }]
    );
    // The failed attempt does not block a correct one.
    let address = w.ids[1].address;
    w.c()
        .extend(route, Target::Address(address), &key, KeyType::Medallion)
        .unwrap();
    w.net.run();
    assert_eq!(w.events(), vec![Event::Extended { route, hops: 2 }]);
}

/// The tagging attack of Appendix G.5, on the wire: the first seller marks
/// a cell on its way out. Nothing recognizable reaches the last seller,
/// and the customer learns the route is gone.
#[test]
fn a_marked_cell_destroys_the_route_and_the_customer_is_told() {
    let mut w = world(3);
    let route = w.chain(3);
    w.events();
    let stream = w.c().begin(route, "example.com", 443).unwrap();
    w.net.run();
    w.events();

    let (first, second) = (w.sellers[0], w.sellers[1]);
    let mut marked = false;
    w.net.set_tap(Box::new(move |from, to, cell| {
        if from == first && to == second && cell[4] == CellKind::Relay as u8 && !marked {
            cell[500] ^= 0x01;
            marked = true;
        }
        Verdict::Deliver
    }));
    w.c().stream_send(route, stream, b"secret request").unwrap();
    w.net.run();
    let events = w.events();
    assert_eq!(
        events,
        vec![Event::Closed {
            route,
            reason: Some(close::FAR_SIDE_GONE),
            broken: false
        }],
        "no data came back: the last seller closed the route, and each seller \
         before it passed the close along"
    );
    for &s in &w.sellers.clone() {
        assert_eq!(w.net.seller(s).route_count(), 0);
    }
}

#[test]
fn a_cell_damaged_on_the_way_back_is_reported_as_a_broken_route() {
    let mut w = world(3);
    let route = w.chain(3);
    w.events();
    let (first, second) = (w.sellers[0], w.sellers[1]);
    w.net.set_tap(Box::new(move |from, to, cell| {
        if from == second && to == first && cell[4] == CellKind::Relay as u8 {
            cell[900] ^= 0x80;
        }
        Verdict::Deliver
    }));
    w.c().probe(route, 2).unwrap();
    w.net.run();
    assert_eq!(
        w.events(),
        vec![Event::Closed {
            route,
            reason: None,
            broken: true
        }]
    );
}

#[test]
fn losing_a_link_in_the_middle_closes_the_route() {
    let mut w = world(3);
    let route = w.chain(3);
    w.events();
    let second = w.sellers[1];
    // The second seller's second link is the one to the third seller.
    w.net.unlink(second, 2);
    w.net.run();
    assert_eq!(
        w.events(),
        vec![Event::Closed {
            route,
            reason: Some(close::FAR_SIDE_GONE),
            broken: false
        }]
    );
}

fn priced(n: usize) -> World {
    // One base unit per cell, and 64 cells of credit.
    let terms = Terms {
        relay_price: 1 << 20,
        proxy_price: 1 << 20,
        credit_limit: 64,
        proxy: true,
    };
    world_with(&vec![terms; n], || Box::new(fsp_seller::AcceptAll))
}

fn terms_for(id: &SellerIdentity, face_value: u64, win_prob: u64) -> TicketTerms {
    TicketTerms {
        program: PROGRAM,
        recipient: id.descriptor.recipient,
        face_value,
        win_prob,
        decay_start: 1_000 + 500,
        expiry: 1_000 + 1_000,
    }
}

#[test]
fn an_unpaid_route_is_cut_off_at_the_credit_limit() {
    let mut w = priced(1);
    let route = w.chain(1);
    w.events();
    let stream = w.c().begin(route, "example.com", 443).unwrap();
    w.net.run();
    assert_eq!(w.events(), vec![Event::StreamConnected { route, stream }]);

    // Each echoed cell costs two: one in, one out.
    let mut refused = false;
    for _ in 0..80 {
        w.c().stream_send(route, stream, b"x").unwrap();
        w.net.run();
        for e in w.events() {
            match e {
                Event::StreamData { .. } => w.c().stream_flushed(route, stream, 1),
                Event::Message { message, .. } => {
                    assert_eq!(
                        *message,
                        Message::Error {
                            command: Command::Data.code(),
                            code: ErrorCode::Unpaid
                        }
                    );
                    refused = true;
                }
                other => panic!("{other:?}"),
            }
        }
        if refused {
            break;
        }
    }
    assert!(refused);
    let seller = w.sellers[0];
    let id = w.net.seller(seller).route_ids()[0];
    let account = w.net.seller(seller).account(id).unwrap().clone();
    assert!(account.over_limit());
    assert!(account.cells() <= 64 + 4, "carried {}", account.cells());

    // A ticket is accepted even now, and service resumes.
    let terms = terms_for(&w.ids[0], 1_000, u64::MAX);
    w.c().pay(route, 0, &terms).unwrap();
    w.net.run();
    assert!(w.events().is_empty());
    assert_eq!(w.echo(route, stream, b"again"), b"again");
    assert_eq!(w.net.winners.len(), 1);
}

#[test]
fn every_seller_in_a_chain_is_paid_and_winners_are_found() {
    let mut w = priced(3);
    let route = w.chain(3);
    w.events();

    // The last seller is paid directly. The others are paid through
    // their successors.
    for hop in 0..3 {
        let terms = terms_for(&w.ids[hop], 5_000, u64::MAX);
        w.c().pay(route, hop, &terms).unwrap();
    }
    w.net.run();
    assert!(w.events().is_empty(), "no seller refused its ticket");

    assert_eq!(w.net.winners.len(), 3);
    for (hop, &s) in w.sellers.clone().iter().enumerate() {
        let id = w.net.seller(s).route_ids()[0];
        assert_eq!(
            w.net.seller(s).account(id).unwrap().paid(),
            5_000,
            "hop {hop}"
        );
        let (_, ticket, rand) = w
            .net
            .winners
            .iter()
            .find(|(node, _, _)| *node == s)
            .expect("each seller found its winner");
        assert_eq!(ticket.recipient, w.ids[hop].descriptor.recipient);
        assert!(ticket.wins::<Sha2>(rand));
    }

    let stream = w.c().begin(route, "example.com", 443).unwrap();
    w.net.run();
    assert_eq!(w.events(), vec![Event::StreamConnected { route, stream }]);
    let data = pattern(200_000);
    assert!(w.echo(route, stream, &data) == data);
}

#[test]
fn tickets_win_about_as_often_as_their_threshold_says() {
    let mut w = priced(1);
    let route = w.chain(1);
    w.events();
    // One in four.
    let win_prob = u64::MAX / 4;
    let rounds = 2_000;
    for _ in 0..rounds {
        let terms = terms_for(&w.ids[0], 400, win_prob);
        w.c().pay(route, 0, &terms).unwrap();
        w.net.run();
    }
    assert!(w.events().is_empty());
    let wins = w.net.winners.len() as f64;
    // Mean 500, standard deviation about 19.4. Five deviations either way.
    assert!((403.0..=597.0).contains(&wins), "{wins} winners");
    let seller = w.sellers[0];
    let id = w.net.seller(seller).route_ids()[0];
    // Credit is by expected value, whichever tickets won.
    let paid = w.net.seller(seller).account(id).unwrap().paid();
    assert!((99 * rounds..=100 * rounds).contains(&paid), "{paid}");
}

#[test]
fn a_ticket_is_refused_when_the_deposit_does_not_back_it() {
    struct Empty;
    impl DepositView for Empty {
        fn backs(&self, _: &[u8; 32], _: &[u8; 32], _: u64) -> bool {
            false
        }
    }
    let terms = Terms {
        relay_price: 1 << 20,
        proxy_price: 1 << 20,
        credit_limit: 64,
        proxy: true,
    };
    let mut w = world_with(&[terms], || Box::new(Empty));
    let route = w.chain(1);
    w.events();
    let t = terms_for(&w.ids[0], 1_000, u64::MAX);
    w.c().pay(route, 0, &t).unwrap();
    w.net.run();
    assert_eq!(
        w.events(),
        vec![Event::Message {
            route,
            hop: 0,
            message: Box::new(Message::Error {
                command: Command::Ticket.code(),
                code: ErrorCode::BadTicket
            })
        }]
    );
    assert!(w.net.winners.is_empty());
}

#[test]
fn a_replayed_ratchet_ticket_pays_once() {
    let mut w = priced(2);
    let route = w.chain(2);
    w.events();
    let (first, second) = (w.sellers[0], w.sellers[1]);
    let terms = terms_for(&w.ids[0], 700, u64::MAX);
    w.c().pay(route, 0, &terms).unwrap();
    // Capture the RATCHET cell as it crosses, then deliver it again.
    let captured = std::rc::Rc::new(std::cell::RefCell::new(None));
    let sink = captured.clone();
    w.net.set_tap(Box::new(move |from, to, cell| {
        if from == second && to == first && cell[4] == CellKind::Ratchet as u8 {
            *sink.borrow_mut() = Some(*cell);
        }
        Verdict::Deliver
    }));
    w.net.run();
    let cell = captured.borrow().expect("a RATCHET cell crossed");
    let id = w.net.seller(first).route_ids()[0];
    assert_eq!(w.net.seller(first).account(id).unwrap().paid(), 700);
    // Link 2 of the first seller is its link to the second.
    w.net.seller(first).handle_cell(2, &cell);
    w.net.run();
    assert_eq!(w.net.seller(first).account(id).unwrap().paid(), 700);
    assert_eq!(w.net.winners.len(), 1);
}

/// Counts cells delivered to the customer.
fn count_cells_to(w: &mut World) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
    let count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (seen, customer) = (count.clone(), w.customer);
    w.net.set_tap(Box::new(move |_, to, _| {
        if to == customer {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Verdict::Deliver
    }));
    count
}

#[test]
fn a_burning_guard_sends_at_the_rate_asked_whatever_the_traffic() {
    use std::sync::atomic::Ordering::Relaxed;
    let mut w = world(3);
    let route = w.chain(3);
    let stream = w.c().begin(route, "example.com", 443).unwrap();
    w.net.run();
    w.events();

    // 100 cells a second from the guard.
    w.c()
        .send(
            route,
            0,
            &Message::Burn {
                rate: 100,
                profile: 0,
            },
        )
        .unwrap();
    w.net.run();
    assert_eq!(w.events(), vec![]);
    let count = count_cells_to(&mut w);

    // An idle second, a millisecond at a time: 100 cells, all filler,
    // which the customer takes in silence.
    for ms in 1..=1_000u64 {
        w.net.tick(ms * 1_000);
    }
    assert_eq!(count.load(Relaxed), 100);
    assert_eq!(w.events(), vec![]);

    // A busy second: the echo of 30 cells of data comes back inside the
    // same 100, no sooner and no faster.
    let data = vec![0x5A; 30 * 997];
    assert_eq!(w.c().stream_send(route, stream, &data).unwrap(), data.len());
    w.net.run();
    assert_eq!(count.load(Relaxed), 100);
    let mut back = Vec::new();
    for ms in 1_001..=2_000u64 {
        w.net.tick(ms * 1_000);
        for e in w.events() {
            match e {
                Event::StreamData { data, .. } => back.extend(data),
                other => panic!("{other:?}"),
            }
        }
        if ms == 1_200 {
            // A fifth of a second carries 20 cells.
            assert_eq!(back.len(), 20 * 997);
        }
    }
    assert_eq!(count.load(Relaxed), 200);
    assert_eq!(back, data);

    // Burning ends, and cells go as they come again.
    w.c()
        .send(
            route,
            0,
            &Message::Burn {
                rate: 0,
                profile: 0,
            },
        )
        .unwrap();
    w.net.run();
    for ms in 2_001..=3_000u64 {
        w.net.tick(ms * 1_000);
    }
    assert_eq!(count.load(Relaxed), 200);
    assert_eq!(w.echo(route, stream, b"after"), b"after");
}

#[test]
fn burning_is_refused_above_the_sellers_limit_and_for_unknown_profiles() {
    let mut w = world(1);
    let route = w.chain(1);
    w.events();
    for (rate, profile) in [(2_001, 0), (100, 1)] {
        w.c()
            .send(route, 0, &Message::Burn { rate, profile })
            .unwrap();
        w.net.run();
        match &w.events()[..] {
            [Event::Message { message, .. }] => assert_eq!(
                **message,
                Message::Error {
                    command: Command::Burn.code(),
                    code: ErrorCode::Unsupported
                }
            ),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_late_tick_does_not_release_a_burst() {
    use std::sync::atomic::Ordering::Relaxed;
    let mut w = world(1);
    let route = w.chain(1);
    w.c()
        .send(
            route,
            0,
            &Message::Burn {
                rate: 1_000,
                profile: 0,
            },
        )
        .unwrap();
    w.net.run();
    let count = count_cells_to(&mut w);
    // Ten seconds pass unnoticed. Ten thousand cells are owed and 51 go.
    w.net.tick(10_000_000);
    assert_eq!(count.load(Relaxed), 51);
    // The rate holds from there.
    for ms in 1..=100u64 {
        w.net.tick(10_000_000 + ms * 1_000);
    }
    assert_eq!(count.load(Relaxed), 151);
}

#[test]
fn filler_is_charged_for_and_stops_when_credit_runs_out() {
    use std::sync::atomic::Ordering::Relaxed;
    // One base unit per cell, and 40 cells of credit.
    let terms = Terms {
        relay_price: 1 << 20,
        proxy_price: 1 << 20,
        credit_limit: 40,
        proxy: true,
    };
    let mut w = world_with(&[terms], || Box::new(fsp_seller::AcceptAll));
    let route = w.chain(1);
    w.c()
        .send(
            route,
            0,
            &Message::Burn {
                rate: 1_000,
                profile: 0,
            },
        )
        .unwrap();
    w.net.run();
    let count = count_cells_to(&mut w);
    for ms in 1..=200u64 {
        w.net.tick(ms * 1_000);
    }
    let sent = count.load(Relaxed);
    assert!(sent > 0 && sent <= 41, "{sent}");
    let seller = w.sellers[0];
    let id = w.net.seller(seller).route_ids()[0];
    assert!(w.net.seller(seller).account(id).unwrap().over_limit());
}

#[test]
fn both_directions_hold_a_fixed_rate_on_the_customers_link() {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let mut w = world(3);
    let route = w.chain(3);
    let stream = w.c().begin(route, "example.com", 443).unwrap();
    w.net.run();
    w.events();

    let up = std::sync::Arc::new(AtomicU64::new(0));
    let down = std::sync::Arc::new(AtomicU64::new(0));
    let (u, d, customer) = (up.clone(), down.clone(), w.customer);
    w.net.set_tap(Box::new(move |from, to, _| {
        if from == customer {
            u.fetch_add(1, Relaxed);
        } else if to == customer {
            d.fetch_add(1, Relaxed);
        }
        Verdict::Deliver
    }));

    // The request itself is the one cell that goes outside the schedule.
    w.c().burn(route, 0, 200).unwrap();
    w.net.run();
    assert_eq!((up.swap(0, Relaxed), down.load(Relaxed)), (1, 0));

    // A hundred cells of data are echoed while the link carries exactly 200 cells
    // a second each way, before, during, and after.
    let data: Vec<u8> = (0..100 * 997).map(|i| (i % 251) as u8).collect();
    let mut sent = 0;
    let mut back = Vec::new();
    for ms in 1..=4_000u64 {
        if ms > 500 && sent < data.len() {
            sent += w.c().stream_send(route, stream, &data[sent..]).unwrap();
        }
        w.net.tick(ms * 1_000);
        for e in w.events() {
            match e {
                Event::StreamData { data, .. } => {
                    w.c().stream_flushed(route, stream, 1);
                    back.extend(data);
                }
                Event::StreamWritable { .. } => {}
                other => panic!("{other:?}"),
            }
        }
        if ms % 1_000 == 0 {
            assert_eq!((up.load(Relaxed), down.load(Relaxed)), (ms / 5, ms / 5));
        }
    }
    assert_eq!(back, data);

    // Ending it lets cells go as they come.
    w.c().burn(route, 0, 0).unwrap();
    w.net.run();
    w.events();
    let before = (up.load(Relaxed), down.load(Relaxed));
    for ms in 4_001..=4_500u64 {
        w.net.tick(ms * 1_000);
    }
    assert_eq!((up.load(Relaxed), down.load(Relaxed)), before);
    assert_eq!(w.echo(route, stream, b"after"), b"after");
}
