//! A customer finds sellers by navigating a simulated Market.
//!
//! The Market here is built by the test, not by the join procedure: every
//! seller is given a Medallion, its forced connections are worked out from
//! all the addresses, links are made, and every routing table is signed by
//! everyone it lists. What is tested is everything a customer does with
//! such a Market, over real sessions and real relay cells.

use std::collections::HashMap;

use fsp_customer::chain::{ChainBuilder, ChainError, Guard, Progress};
use fsp_customer::{Customer, Event};
use fsp_proto::entropy::TestEntropy;
use fsp_proto::medallion::{
    BlockHashes, Network as Params, check_continuity, continuity_statement, generate,
};
use fsp_proto::ring::{Address, cmp, distance, forced_connections};
use fsp_proto::table::{check_table, next_hop, sign_as_entry, sign_as_owner};
use fsp_seller::Position;
use fsp_sim::{Network, NodeId, SellerIdentity, Terms};
use fsp_wire::cell::KeyType;
use fsp_wire::hash::{Sha2, Sha256};
use fsp_wire::medallion::Medallion;
use fsp_wire::message::{Message, Purpose, Target};
use fsp_wire::table::{SignedTable, TableEntry};

struct Chain;

fn hash_of(cycle: u64) -> [u8; 32] {
    Sha2::hashv(&[b"block", &cycle.to_le_bytes()])
}

impl BlockHashes for Chain {
    fn cycle_hash(&self, cycle: u64) -> Option<[u8; 32]> {
        Some(hash_of(cycle))
    }
}

const CYCLE: u64 = 10;
const NOW: u64 = CYCLE * 150 + 30;

fn params() -> Params {
    Params {
        pow: fsp_pow::Params::new(48, 5).unwrap(),
        cycle_slots: 150,
        regeneration_slots: 4_000,
    }
}

struct Member {
    node: NodeId,
    id: SellerIdentity,
    medallion: Medallion,
    address: Address,
}

struct Market {
    net: Network,
    members: Vec<Member>,
    customer: NodeId,
    guard_link: u32,
}

fn market(n: usize) -> Market {
    let mut net = Network::new();
    let members: Vec<Member> = (0..n)
        .map(|i| {
            let id = SellerIdentity::new(&format!("m{i}"), Terms::default());
            let medallion =
                generate(&params(), &id.medallion_secret, CYCLE, &hash_of(CYCLE)).unwrap();
            let address = medallion.address::<Sha2>().unwrap();
            let node = net.add_seller(id.build(&format!("m{i}")));
            Member {
                node,
                id,
                medallion,
                address,
            }
        })
        .collect();
    let addresses: Vec<Address> = members.iter().map(|m| m.address).collect();
    let index: HashMap<Address, usize> =
        addresses.iter().enumerate().map(|(i, a)| (*a, i)).collect();

    // One link for each pair that is a forced connection in either
    // direction.
    let mut links: HashMap<(usize, usize), (u32, u32)> = HashMap::new();
    let forced: Vec<Vec<Address>> = addresses
        .iter()
        .map(|a| forced_connections(a, &addresses))
        .collect();
    for (i, list) in forced.iter().enumerate() {
        for a in list {
            let j = index[a];
            let key = (i.min(j), i.max(j));
            let (lo, hi) = *links
                .entry(key)
                .or_insert_with(|| net.link(members[key.0].node, members[key.1].node));
            let mine = if i == key.0 { lo } else { hi };
            net.seller(members[i].node).set_target(*a, mine);
        }
    }

    for i in 0..n {
        let mut table = SignedTable {
            owner_key: members[i].id.medallion_key,
            founding_cycle: CYCLE,
            issue_cycle: CYCLE,
            entries: forced[i]
                .iter()
                .map(|a| TableEntry {
                    address: *a,
                    key: members[index[a]].id.medallion_key,
                })
                .collect(),
            owner_signature: [0; 64],
            entry_signatures: vec![[0; 64]; forced[i].len()],
        };
        sign_as_owner(&mut table, &members[i].id.medallion_secret).unwrap();
        for (k, a) in forced[i].iter().enumerate() {
            sign_as_entry(&mut table, k, &members[index[a]].id.medallion_secret).unwrap();
        }
        let position = Position {
            founding: members[i].medallion.clone(),
            current: members[i].medallion.clone(),
            continuity: continuity_statement(
                &members[i].id.continuity_secret,
                &members[i].id.medallion_secret,
                CYCLE,
            ),
            table,
        };
        let node = members[i].node;
        net.seller(node).set_position(Some(position));
        net.seller(node).set_slot(NOW);
    }

    let customer = net.add_customer(Customer::new(
        [0xC1; 32],
        Box::new(TestEntropy::new(b"market customer")),
    ));
    let (guard_link, _) = net.link(customer, members[0].node);
    Market {
        net,
        members,
        customer,
        guard_link,
    }
}

impl Market {
    fn one_message(&mut self) -> Message {
        self.net.run();
        let mut events = self.net.take_events(self.customer);
        assert_eq!(events.len(), 1, "{events:?}");
        match events.remove(0) {
            Event::Message { message, .. } => *message,
            other => panic!("{other:?}"),
        }
    }

    /// Opens a route to the guard and checks its position against its
    /// continuity key, as a returning customer does.
    fn open_at_guard(&mut self) -> u32 {
        let guard_key = self.members[0].id.continuity_key;
        let customer = self.customer;
        let route = self
            .net
            .customer(customer)
            .open_route(self.guard_link, &guard_key, KeyType::Continuity)
            .unwrap();
        self.net.run();
        assert_eq!(
            self.net.take_events(customer),
            vec![Event::Extended { route, hops: 1 }]
        );
        self.net
            .customer(customer)
            .send(route, 0, &Message::MedallionGet)
            .unwrap();
        match self.one_message() {
            Message::Medallion {
                founding,
                current,
                continuity,
            } => {
                fsp_proto::medallion::check_position(&params(), &Chain, &founding, &current, NOW)
                    .unwrap();
                check_continuity(
                    &continuity,
                    &guard_key,
                    &founding.public_key,
                    founding.cycle,
                )
                .unwrap();
            }
            other => panic!("{other:?}"),
        }
        route
    }

    /// Navigates from the guard toward `target`, checking every table,
    /// and returns the address arrived at and the number of sellers on
    /// the route.
    fn navigate(&mut self, target: &Address) -> (Address, usize) {
        let (route, owner, _, hops) = self.navigate_and_hold(target);
        let customer = self.customer;
        self.net.customer(customer).close_route(route);
        self.net.run();
        self.net.take_events(customer);
        (owner, hops)
    }

    /// Navigates as [`Market::navigate`] does and leaves the route open.
    /// Returns the route, the address and Medallion key arrived at, and
    /// the number of sellers on the route.
    fn navigate_and_hold(&mut self, target: &Address) -> (u32, Address, [u8; 32], usize) {
        let customer = self.customer;
        let route = self.open_at_guard();
        let mut expected: Option<TableEntry> = None;
        loop {
            let hop = self.net.customer(customer).hops(route) - 1;
            self.net
                .customer(customer)
                .send(route, hop, &Message::TableGet)
                .unwrap();
            let (owner, table) = match self.one_message() {
                Message::Table {
                    founding,
                    current,
                    table,
                    ..
                } => {
                    let owner =
                        check_table(&params(), &Chain, &founding, &current, &table, NOW).unwrap();
                    (owner, table)
                }
                other => panic!("{other:?}"),
            };
            // The Peddler reached is the one the previous table named.
            if let Some(entry) = expected {
                assert_eq!(owner, entry.address);
                assert_eq!(table.owner_key, entry.key);
            }
            let Some(next) = next_hop(&owner, &table.entries, target).copied() else {
                return (route, owner, table.owner_key, hop + 1);
            };
            self.net
                .customer(customer)
                .extend(
                    route,
                    Target::Address(next.address),
                    &next.key,
                    KeyType::Medallion,
                )
                .unwrap();
            self.net.run();
            assert_eq!(
                self.net.take_events(customer),
                vec![Event::Extended {
                    route,
                    hops: hop + 2
                }]
            );
            expected = Some(next);
        }
    }
}

#[test]
fn navigation_over_real_routes_arrives_where_the_ring_says() {
    let mut m = market(32);
    let addresses: Vec<Address> = m.members.iter().map(|x| x.address).collect();
    let mut longest = 0;
    let mut reached = std::collections::HashSet::new();
    for t in 0..24u8 {
        let target = Sha2::hashv(&[b"random target", &[t]]);
        let expected = *addresses
            .iter()
            .min_by(|a, b| cmp(&distance(a, &target), &distance(b, &target)))
            .unwrap();
        let (arrived, hops) = m.navigate(&target);
        assert_eq!(arrived, expected, "target {t}");
        longest = longest.max(hops);
        reached.insert(arrived);
    }
    // About log2(32) = 5 beyond the guard. Allow twice that.
    assert!(longest <= 11, "longest route had {longest} sellers");
    // Random targets select many different sellers.
    assert!(
        reached.len() >= 10,
        "only {} distinct sellers",
        reached.len()
    );
    // Every route was closed behind the navigation.
    for i in 0..m.members.len() {
        let node = m.members[i].node;
        assert_eq!(m.net.seller(node).route_count(), 0, "member {i}");
    }
}

#[test]
fn a_seller_with_no_position_says_so() {
    let mut m = market(4);
    let node = m.members[0].node;
    m.net.seller(node).set_position(None);
    let guard_key = m.members[0].id.continuity_key;
    let customer = m.customer;
    let route = m
        .net
        .customer(customer)
        .open_route(m.guard_link, &guard_key, KeyType::Continuity)
        .unwrap();
    m.net.run();
    m.net.take_events(customer);
    m.net
        .customer(customer)
        .send(route, 0, &Message::TableGet)
        .unwrap();
    assert!(matches!(m.one_message(), Message::Error { .. }));
}

/// The chain-building procedure of Appendix G.6, steps 1 to 6: a guard, a
/// relay and a proxy found through the Market, joined by links made for
/// this customer alone.
#[test]
fn a_chain_is_built_over_service_links_and_carries_a_stream() {
    let mut m = market(24);
    let customer = m.customer;
    let guard = m.members[0].address;

    // Step 2. Two navigation routes, both through the guard, to two
    // sellers that are neither the guard nor each other.
    let mut found: Vec<(u32, Address, [u8; 32])> = Vec::new();
    let mut t = 0u8;
    while found.len() < 2 {
        let target = Sha2::hashv(&[b"chain target", &[t]]);
        t += 1;
        let (route, address, key, _) = m.navigate_and_hold(&target);
        if address == guard || found.iter().any(|f| f.1 == address) {
            m.net.customer(customer).close_route(route);
            m.net.run();
            m.net.take_events(customer);
        } else {
            found.push((route, address, key));
        }
    }
    let (relay_route, _, relay_key) = found[0];
    let (proxy_route, _, proxy_key) = found[1];

    // Step 1. The chain route begins at the guard.
    let chain = m.open_at_guard();

    let join = |m: &mut Market, hop: usize, handle: u16, far_route: u32, far_key: [u8; 32]| {
        // Step 3. The near seller offers, the far seller answers, and the
        // near seller is given the answer.
        m.net
            .customer(customer)
            .send(
                chain,
                hop,
                &Message::OfferGet {
                    handle,
                    peer: far_key,
                },
            )
            .unwrap();
        let offer = match m.one_message() {
            Message::Offer {
                handle: h,
                description,
            } => {
                assert_eq!(h, handle);
                assert_eq!(description.peer, far_key);
                description
            }
            other => panic!("{other:?}"),
        };
        let far_hop = m.net.customer(customer).hops(far_route) - 1;
        m.net
            .customer(customer)
            .send(
                far_route,
                far_hop,
                &Message::Accept {
                    purpose: Purpose::Service,
                    description: offer,
                },
            )
            .unwrap();
        let answer = match m.one_message() {
            Message::Answer(description) => {
                assert_eq!(description.signer, far_key);
                description
            }
            other => panic!("{other:?}"),
        };
        m.net
            .customer(customer)
            .send(
                chain,
                hop,
                &Message::AnswerPut {
                    handle,
                    description: answer,
                },
            )
            .unwrap();
        assert_eq!(m.one_message(), Message::Linked { handle, status: 0 });
        // Step 4. The chain route is extended over the new link.
        m.net
            .customer(customer)
            .extend(chain, Target::Link(handle), &far_key, KeyType::Medallion)
            .unwrap();
        m.net.run();
        assert_eq!(
            m.net.take_events(customer),
            vec![Event::Extended {
                route: chain,
                hops: hop + 2
            }]
        );
    };
    join(&mut m, 0, 1, relay_route, relay_key);
    // Step 5. The same again, one seller further along.
    join(&mut m, 1, 1, proxy_route, proxy_key);

    // Step 6. The navigation routes are closed and a stream is opened.
    for route in [relay_route, proxy_route] {
        m.net.customer(customer).close_route(route);
    }
    m.net.run();
    assert!(
        m.net
            .take_events(customer)
            .iter()
            .all(|e| matches!(e, Event::Closed { .. }))
    );

    let stream = m
        .net
        .customer(customer)
        .begin(chain, "example.com", 443)
        .unwrap();
    m.net.run();
    assert_eq!(
        m.net.take_events(customer),
        vec![Event::StreamConnected {
            route: chain,
            stream
        }]
    );
    let sent = m
        .net
        .customer(customer)
        .stream_send(chain, stream, b"through three sellers")
        .unwrap();
    assert_eq!(sent, 21);
    m.net.run();
    assert_eq!(
        m.net.take_events(customer),
        vec![Event::StreamData {
            route: chain,
            stream,
            data: b"through three sellers".to_vec()
        }]
    );

    // Only the chain's three sellers still hold a route.
    let holding = (0..m.members.len())
        .filter(|&i| {
            let node = m.members[i].node;
            m.net.seller(node).route_count() > 0
        })
        .count();
    assert_eq!(holding, 3);

    // Closing the chain takes with it the two service links made for it,
    // and nothing else.
    let links = m.net.link_count();
    m.net.customer(customer).close_route(chain);
    m.net.run();
    assert_eq!(m.net.link_count(), links - 2);
    for i in 0..m.members.len() {
        let node = m.members[i].node;
        assert_eq!(m.net.seller(node).route_count(), 0);
    }
}

#[test]
fn an_offer_cannot_be_answered_by_or_replayed_to_another_seller() {
    let mut m = market(8);
    let customer = m.customer;
    let chain = m.open_at_guard();
    // Any two other members will do. Reach each by extending from the
    // guard, whose table lists them, or skip the test's point if not.
    let (a, b) = (m.members[1].id.medallion_key, m.members[2].id.medallion_key);
    m.net
        .customer(customer)
        .send(chain, 0, &Message::OfferGet { handle: 7, peer: a })
        .unwrap();
    let offer = match m.one_message() {
        Message::Offer { description, .. } => description,
        other => panic!("{other:?}"),
    };
    // The offer names seller A. Delivered to the guard itself, which is
    // not A, it is refused.
    let side = m.open_at_guard();
    m.net
        .customer(customer)
        .send(
            side,
            0,
            &Message::Accept {
                purpose: Purpose::Service,
                description: offer.clone(),
            },
        )
        .unwrap();
    assert!(matches!(m.one_message(), Message::Error { .. }));
    // An answer signed by B is not an answer from A.
    let mut forged = offer;
    forged.signer = b;
    forged.peer = m.members[0].id.medallion_key;
    m.net
        .customer(customer)
        .send(
            chain,
            0,
            &Message::AnswerPut {
                handle: 7,
                description: forged,
            },
        )
        .unwrap();
    assert!(matches!(m.one_message(), Message::Error { .. }));
    // Extending over a link that was never made fails cleanly.
    m.net
        .customer(customer)
        .extend(chain, Target::Link(7), &a, KeyType::Medallion)
        .unwrap();
    assert!(matches!(m.one_message(), Message::Error { .. }));
}

impl Market {
    /// Runs a chain builder to its end, giving it every event.
    fn build_chain(
        &mut self,
        seed: [u8; 32],
        attempts: u32,
    ) -> Result<fsp_customer::chain::Chain, ChainError> {
        let customer = self.customer;
        let guard = Guard {
            link: self.guard_link,
            continuity_key: self.members[0].id.continuity_key,
        };
        let mut builder =
            ChainBuilder::start(self.net.customer(customer), guard, params(), seed, attempts)?;
        let mut result = None;
        loop {
            self.net.run();
            let events = self.net.take_events(customer);
            if events.is_empty() {
                break;
            }
            for event in events {
                match builder.handle_event(self.net.customer(customer), &event, &Chain, NOW) {
                    Progress::NotMine => panic!("stray event {event:?}"),
                    Progress::Working => {}
                    Progress::Built(chain) => result = Some(Ok(chain)),
                    Progress::Failed(e) => result = Some(Err(e)),
                }
            }
        }
        assert!(builder.is_finished());
        result.expect("the builder stopped without a result")
    }

    fn routes_held(&mut self) -> usize {
        (0..self.members.len())
            .map(|i| {
                let node = self.members[i].node;
                self.net.seller(node).route_count()
            })
            .sum()
    }
}

#[test]
fn the_chain_builder_builds_a_chain_that_carries_a_stream() {
    let mut m = market(24);
    let customer = m.customer;
    let links = m.net.link_count();
    for round in 0..4u8 {
        let chain = m.build_chain([round; 32], 8).unwrap();
        let guard = m.members[0].address;
        assert_eq!(chain.guard, guard);
        assert_ne!(chain.relay.address, guard);
        assert_ne!(chain.proxy.address, guard);
        assert_ne!(chain.relay.address, chain.proxy.address);
        assert_eq!(m.net.customer(customer).hops(chain.route), 3);
        // Nothing is left behind but the chain and its two links.
        assert_eq!(m.routes_held(), 3);
        assert_eq!(m.net.link_count(), links + 2);

        let stream = m
            .net
            .customer(customer)
            .begin(chain.route, "example.com", 443)
            .unwrap();
        m.net.run();
        assert_eq!(
            m.net.take_events(customer),
            vec![Event::StreamConnected {
                route: chain.route,
                stream
            }]
        );
        m.net
            .customer(customer)
            .stream_send(chain.route, stream, b"built by the library")
            .unwrap();
        m.net.run();
        assert_eq!(
            m.net.take_events(customer),
            vec![Event::StreamData {
                route: chain.route,
                stream,
                data: b"built by the library".to_vec()
            }]
        );
        m.net.customer(customer).close_route(chain.route);
        m.net.run();
        m.net.take_events(customer);
        assert_eq!(m.routes_held(), 0);
        assert_eq!(m.net.link_count(), links);
    }
}

#[test]
fn the_chain_builder_cleans_up_when_links_cannot_form() {
    let mut m = market(24);
    let links = m.net.link_count();
    m.net.refuse_links = true;
    assert_eq!(m.build_chain([9; 32], 8), Err(ChainError::LinkFailed));
    assert_eq!(m.routes_held(), 0);
    assert_eq!(m.net.link_count(), links);
}

#[test]
fn the_chain_builder_gives_up_in_a_market_too_small() {
    // With two sellers there is a guard and one other, and no third.
    let mut m = market(2);
    assert_eq!(m.build_chain([3; 32], 6), Err(ChainError::NoSuitableSeller));
    assert_eq!(m.routes_held(), 0);
}

#[test]
fn the_chain_builder_refuses_a_guard_that_is_not_the_one_it_knows() {
    let mut m = market(8);
    let customer = m.customer;
    let guard = Guard {
        link: m.guard_link,
        // Another seller's continuity key: the session cannot be made.
        continuity_key: m.members[1].id.continuity_key,
    };
    let mut builder =
        ChainBuilder::start(m.net.customer(customer), guard, params(), [1; 32], 4).unwrap();
    m.net.run();
    let events = m.net.take_events(customer);
    assert!(!events.is_empty());
    let mut failed = false;
    for event in events {
        if let Progress::Failed(_) =
            builder.handle_event(m.net.customer(customer), &event, &Chain, NOW)
        {
            failed = true;
        }
    }
    assert!(failed);
    assert_eq!(m.routes_held(), 0);
}
