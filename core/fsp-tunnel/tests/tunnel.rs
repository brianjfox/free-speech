//! The tunnel driven end to end, in one process: a second TCP/IP stack
//! plays the operating system and its applications, and the test plays
//! the embedder.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use common::{
    OS_V4, OS_V6, TYPE_A, TYPE_AAAA, World, client_hello, dns_query, ip_packet, ip_payload, noise,
    protocol, udp_packet,
};
use fsp_tunnel::{Config, Dropped, End, Event, FlowId, Reason, Tunnel};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::tcp::State;
use smoltcp::wire::{
    Icmpv4Message, Icmpv4Packet, Icmpv4Repr, Icmpv6Message, Icmpv6Packet, IpAddress, IpProtocol,
};

const SECOND: u64 = 1_000_000;

fn world() -> World {
    World::new(Config::default())
}

fn in_v4_range(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V4(a) if a.octets()[..2] == [198, 19])
}

fn in_v6_range(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V6(a) if a.segments()[..4] == [0xfd8f, 0x5e3a, 0x91c4, 1])
}

/// The one recent drop with this reason.
fn dropped(w: &World, reason: Reason) -> Dropped {
    let report = w.tunnel.report();
    let mut found = report.recent.into_iter().filter(|d| d.reason == reason);
    let first = found.next().expect("a drop with this reason");
    assert!(
        found.next().is_none(),
        "more than one drop with this reason"
    );
    first
}

fn opened(w: &World) -> usize {
    w.events
        .iter()
        .filter(|e| matches!(e, Event::FlowOpened { .. }))
        .count()
}

fn count(w: &World, wanted: &Event) -> usize {
    w.events.iter().filter(|e| *e == wanted).count()
}

#[test]
fn the_tunnel_can_move_between_threads() {
    fn is_send<T: Send>() {}
    is_send::<Tunnel>();
}

#[test]
fn bad_configurations_are_refused() {
    assert!(Tunnel::new(Config::default()).is_ok());
    let bad = [
        Config {
            mtu: 576,
            ..Config::default()
        },
        Config {
            max_flows: 0,
            ..Config::default()
        },
        Config {
            names_max: 70_000,
            ..Config::default()
        },
        Config {
            dns_address_v4: Ipv4Addr::BROADCAST,
            ..Config::default()
        },
        Config {
            keep_alive_micros: Some(200 * SECOND),
            ..Config::default()
        },
    ];
    for config in bad {
        assert!(Tunnel::new(config).is_err());
    }
}

#[test]
fn dns_gives_each_name_one_address_per_family() {
    let mut w = world();
    let a = w.query("www.example.com", TYPE_A, false).unwrap();
    assert_eq!(a.rcode, 0);
    assert_eq!(a.answers.len(), 1);
    assert_eq!(a.ttl, Some(30));
    assert!(in_v4_range(a.answers[0]));

    let aaaa = w.query("www.example.com", TYPE_AAAA, false).unwrap();
    assert_eq!(aaaa.rcode, 0);
    assert_eq!(aaaa.answers.len(), 1);
    assert!(in_v6_range(aaaa.answers[0]));

    // The same name again, in another case, gets the same addresses.
    assert_eq!(w.query("WWW.Example.COM", TYPE_A, false).unwrap(), a);
    assert_eq!(w.query("www.example.com", TYPE_AAAA, true).unwrap(), aaaa);
    // Another name gets others.
    let other = w.query("other.example.com", TYPE_A, false).unwrap();
    assert!(in_v4_range(other.answers[0]));
    assert_ne!(other.answers, a.answers);

    let report = w.tunnel.report();
    assert_eq!(report.names, 2);
    assert_eq!(report.counters.dns_answered, 5);
}

#[test]
fn dns_answers_other_types_and_unusable_names_with_nothing() {
    let mut w = world();
    // HTTPS, SVCB, TXT, MX, PTR, ANY.
    for qtype in [65, 64, 16, 15, 12, 255] {
        let reply = w.query("www.example.com", qtype, false).unwrap();
        assert_eq!((reply.rcode, reply.answers.len()), (0, 0), "type {qtype}");
    }
    for name in [
        "printer.local",
        "localhost",
        "use-application-dns.net",
        "_service.example.com",
        "1.0.18.198.in-addr.arpa",
    ] {
        for qtype in [TYPE_A, TYPE_AAAA] {
            let reply = w.query(name, qtype, false).unwrap();
            assert_eq!((reply.rcode, reply.answers.len()), (0, 0), "{name}");
        }
    }
    // None of that put a name in the table.
    assert_eq!(w.tunnel.report().names, 0);
}

#[test]
fn dns_ignores_malformed_queries() {
    let mut w = world();
    let src: IpAddress = OS_V4.into();
    let dst: IpAddress = w.config.dns_address_v4.into();
    let good = dns_query(9, "www.example.com", TYPE_A);

    let mut truncated = good.clone();
    truncated.truncate(good.len() - 3);
    let mut response = good.clone();
    response[2] |= 0x80;
    let mut no_question = good.clone();
    no_question[5] = 0;
    let mut pointer = good.clone();
    pointer[12] = 0xc0;
    let cases = [
        truncated,
        response,
        no_question,
        pointer,
        vec![],
        vec![0; 11],
    ];
    let n = cases.len() as u64;
    for query in cases {
        let replies = w.inject(&udp_packet(src, 5353, dst, 53, &query));
        assert!(replies.is_empty());
    }
    // A UDP checksum that is wrong.
    let mut corrupt = udp_packet(src, 5353, dst, 53, &good);
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff;
    assert!(w.inject(&corrupt).is_empty());

    let report = w.tunnel.report();
    assert_eq!(report.counters.ignored, n + 1);
    assert_eq!(report.counters.dns_answered, 0);
    assert_eq!(report.names, 0);
    // The good query is answered.
    assert_eq!(w.inject(&udp_packet(src, 5353, dst, 53, &good)).len(), 1);
}

#[test]
fn dns_evicts_the_least_recently_used_name_but_never_one_in_use() {
    let mut w = World::new(Config {
        names_max: 3,
        ..Config::default()
    });
    let (_, flow_a, _) = w.open("a.example", 443);
    let a = w.resolve("a.example");
    let b = w.resolve("b.example");
    let c = w.resolve("c.example");
    assert_eq!(w.tunnel.report().names, 3);

    // `a` is the least recently used, and has an open flow. `b` goes.
    w.resolve("d.example");
    w.resolve("e.example");
    assert_eq!(w.tunnel.report().names, 3);
    assert_eq!(w.resolve("a.example"), a);

    // The addresses `b` and `c` had stand for nothing now.
    for stale in [b, c] {
        let socket = w.connect(stale, 443);
        w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    }
    assert_eq!(w.tunnel.report().counters.no_host_name, 2);
    // A name that comes back gets an address, and not its old one yet.
    assert_ne!(w.resolve("b.example"), b);

    // With every entry in use, a new name cannot be served.
    w.open("b.example", 443);
    let last = w.resolve("last.example");
    w.open_at(last, "last.example", 443);
    assert_eq!(w.tunnel.report().names, 3);
    let reply = w.query("new.example", TYPE_A, false).unwrap();
    assert_eq!((reply.rcode, reply.answers.len()), (2, 0));
    assert_eq!(w.resolve("a.example"), a);

    // When a flow ends, its name can be evicted again.
    w.tunnel.flow_end(flow_a, End::Reset);
    w.run_until("flow gone", |w| w.tunnel.report().flows == 2);
    assert!(in_v4_range(w.resolve("new.example")));
    let socket = w.connect(a, 443);
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    assert_eq!(w.tunnel.report().counters.no_host_name, 3);
}

#[test]
fn a_tls_flow_is_carried_end_to_end() {
    let mut w = world();
    let (socket, flow, hello) = w.open("www.example.com", 443);
    assert!(w.saw(|e| *e == Event::FlowReadable { flow }));

    // Nothing is taken toward the application until the far side is
    // connected.
    assert_eq!(w.tunnel.flow_send(flow, b"early"), 0);
    // The ClientHello is the flow's first data.
    assert_eq!(w.recv_all(flow), hello);
    w.tunnel.flow_connected(flow);
    w.run_until("writable", |w| {
        w.saw(|e| *e == Event::FlowWritable { flow })
    });

    let up = noise(300_000, 11);
    let down = noise(400_000, 12);
    w.exchange(socket, flow, &up, &down);

    // An idle flow asks for the clock only for its keep-alive probe.
    let quiet = w.now;
    w.run(5);
    let next = w.tunnel.next_tick(w.now).expect("a keep-alive timer");
    assert!(
        next > quiet + 20 * SECOND && next <= quiet + 31 * SECOND,
        "next tick {} after the exchange",
        next - quiet
    );

    // The application sends a little more and closes. The close is not
    // reported while those bytes wait to be taken.
    let tail = noise(5_000, 13);
    assert_eq!(w.socket(socket).send_slice(&tail).unwrap(), tail.len());
    w.socket(socket).close();
    w.run(300);
    assert!(!w.saw(|e| *e == Event::FlowClosed { flow }));
    assert_eq!(w.recv_all(flow), tail);
    w.run_until("closed", |w| w.saw(|e| *e == Event::FlowClosed { flow }));
    assert_eq!(*w.events.last().unwrap(), Event::FlowClosed { flow });

    // The flow is over for the embedder, and the connection finishes
    // closing on its own.
    assert_eq!(w.tunnel.flow_send(flow, b"late"), 0);
    w.run_until("flow gone", |w| w.tunnel.report().flows == 0);
    w.run_until("application closed", |w| {
        matches!(w.socket(socket).state(), State::TimeWait | State::Closed)
    });

    let report = w.tunnel.report();
    assert_eq!(report.counters.flows_opened, 1);
    assert!(report.recent.is_empty());
    assert_eq!(count(&w, &Event::FlowClosed { flow }), 1);
}

#[test]
fn the_far_side_can_close_a_flow() {
    let mut w = world();
    let (socket, flow, hello) = w.open("www.example.com", 8443);
    assert_eq!(w.recv_all(flow), hello);
    w.tunnel.flow_connected(flow);

    // The far side's last bytes, then its close.
    let last = noise(20_000, 21);
    assert_eq!(w.tunnel.flow_send(flow, &last), last.len());
    w.tunnel.flow_end(flow, End::Closed);
    let seen = w.events.len();

    // The application gets every byte and then the end of the stream.
    let mut got = Vec::new();
    w.run_until("end of stream", |w| {
        got.extend(w.app_read(socket));
        w.socket(socket).state() == State::CloseWait && !w.socket(socket).can_recv()
    });
    assert_eq!(got, last);

    // What the application sends now goes nowhere, and does not stop it
    // from closing.
    w.socket(socket).send_slice(&noise(40_000, 22)).unwrap();
    w.socket(socket).close();
    w.run_until("application closed", |w| {
        w.socket(socket).state() == State::Closed
    });
    w.run_until("flow gone", |w| w.tunnel.report().flows == 0);

    // Ending a flow is the last the embedder hears of it.
    assert_eq!(&w.events[seen..], &[]);
    assert!(w.tunnel.report().recent.is_empty());
}

#[test]
fn an_application_that_never_closes_is_reset_after_the_linger() {
    let mut w = world();
    let (socket, flow, _) = w.open("www.example.com", 443);
    w.tunnel.flow_connected(flow);
    w.tunnel.flow_end(flow, End::Closed);
    let start = w.now;
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    assert!((10 * SECOND..12 * SECOND).contains(&(w.now - start)));
    w.run_until("flow gone", |w| w.tunnel.report().flows == 0);
}

#[test]
fn an_application_reset_closes_the_flow() {
    let mut w = world();
    let (socket, flow, _) = w.open("www.example.com", 443);
    w.tunnel.flow_connected(flow);
    w.socket(socket).abort();
    w.run_until("closed", |w| w.saw(|e| *e == Event::FlowClosed { flow }));
    w.run_until("flow gone", |w| w.tunnel.report().flows == 0);
    assert!(w.tunnel.report().recent.is_empty());
}

#[test]
fn a_flow_that_is_not_tls_is_refused() {
    let mut w = world();
    let addr = w.resolve("plain.example.com");
    let socket = w.connect(addr, 80);
    w.run_until("connect", |w| w.socket(socket).may_send());
    w.socket(socket)
        .send_slice(b"GET / HTTP/1.1\r\nHost: plain.example.com\r\n\r\n")
        .unwrap();
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    w.run_until("flow gone", |w| w.tunnel.report().flows == 0);

    assert_eq!(opened(&w), 0);
    assert_eq!(w.tunnel.report().counters.not_tls, 1);
    let drop = dropped(&w, Reason::NotTls);
    assert_eq!(
        (drop.host.as_deref(), drop.port, drop.count),
        (Some("plain.example.com"), 80, 1)
    );
}

#[test]
fn a_hello_for_another_name_or_no_name_is_refused() {
    let mut w = world();
    let addr = w.resolve("www.example.com");
    for sni in [Some("evil.example.net"), None] {
        let socket = w.connect(addr, 443);
        w.run_until("connect", |w| w.socket(socket).may_send());
        w.socket(socket).send_slice(&client_hello(sni)).unwrap();
        w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    }
    w.run_until("flows gone", |w| w.tunnel.report().flows == 0);

    assert_eq!(opened(&w), 0);
    let report = w.tunnel.report();
    assert_eq!(report.counters.tls_check, 2);
    assert_eq!(report.counters.of(Reason::TlsCheck), 2);
    assert_eq!(report.counters.not_tls, 0);
    // Two refusals of the same kind share one entry.
    let drop = dropped(&w, Reason::TlsCheck);
    assert_eq!(
        (drop.host.as_deref(), drop.port, drop.count),
        (Some("www.example.com"), 443, 2)
    );
}

#[test]
fn a_hello_in_pieces_is_put_together() {
    let mut w = world();
    let addr = w.resolve("www.example.com");
    let socket = w.connect(addr, 443);
    w.run_until("connect", |w| w.socket(socket).may_send());
    let hello = client_hello(Some("WWW.example.com"));
    // Three segments, with time between them.
    for piece in [&hello[..3], &hello[3..60], &hello[60..]] {
        assert_eq!(opened(&w), 0);
        w.socket(socket).send_slice(piece).unwrap();
        w.run(5);
    }
    let flow = match w.events.first() {
        Some(Event::FlowOpened { flow, host, port }) => {
            assert_eq!((host.as_str(), *port), ("www.example.com", 443));
            *flow
        }
        other => panic!("expected the flow to open, got {other:?}"),
    };
    assert_eq!(w.recv_all(flow), hello);
}

#[test]
fn a_flow_to_an_address_never_handed_out_is_refused() {
    let mut w = world();
    let targets: [(IpAddr, u16); 4] = [
        (Ipv4Addr::new(203, 0, 113, 5).into(), 443),
        // In the synthetic range, but standing for no name.
        (Ipv4Addr::new(198, 19, 200, 200).into(), 443),
        (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5).into(), 443),
        // DNS over TCP to the tunnel itself.
        (w.config.dns_address_v4.into(), 53),
    ];
    for (addr, port) in targets {
        let socket = w.connect(addr, port);
        w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    }
    assert_eq!(opened(&w), 0);
    let report = w.tunnel.report();
    assert_eq!(report.flows, 0);
    assert_eq!(report.counters.no_host_name, 4);
    let ports: Vec<_> = report
        .recent
        .iter()
        .map(|d| (d.reason, d.host.clone(), d.port, d.count))
        .collect();
    assert_eq!(
        ports,
        [
            (Reason::NoHostName, None, 443, 3),
            (Reason::NoHostName, None, 53, 1)
        ]
    );
}

#[test]
fn a_refusal_or_failure_on_the_far_side_resets_and_is_recorded() {
    let mut w = world();
    let cases = [
        (End::Refused, Some(Reason::Refused), "refused.example"),
        (End::Failed, Some(Reason::Failed), "failed.example"),
        (End::Reset, None, "reset.example"),
    ];
    for (how, _, name) in cases {
        let (socket, flow, _) = w.open(name, 443);
        let seen = w.events.len();
        w.tunnel.flow_end(flow, how);
        w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
        assert_eq!(&w.events[seen..], &[]);
    }
    w.run_until("flows gone", |w| w.tunnel.report().flows == 0);

    let report = w.tunnel.report();
    assert_eq!(report.counters.refused, 1);
    assert_eq!(report.counters.failed, 1);
    assert_eq!(report.recent.len(), 2);
    for (_, reason, name) in cases {
        let Some(reason) = reason else { continue };
        let drop = dropped(&w, reason);
        assert_eq!((drop.host.as_deref(), drop.port), (Some(name), 443));
    }
}

#[test]
fn quic_is_refused_at_once_and_other_udp_is_dropped() {
    let mut w = world();
    let name = "quic.example.com";
    let v4 = w.resolve(name);
    let v6 = w.query(name, TYPE_AAAA, true).unwrap().answers[0];
    let initial = noise(1200, 5);

    // IPv4: ICMP "port unreachable" from the address the datagram went
    // to, quoting the datagram's IP header and UDP header.
    let datagram = udp_packet(OS_V4.into(), 50_000, v4.into(), 443, &initial);
    let replies = w.inject(&datagram);
    assert_eq!(replies.len(), 1);
    assert_eq!(protocol(&replies[0]), IpProtocol::Icmp);
    let (src, dst, payload) = ip_payload(&replies[0]);
    assert_eq!((src, dst), (v4.into(), OS_V4.into()));
    let icmp = Icmpv4Packet::new_checked(payload).unwrap();
    assert!(icmp.verify_checksum());
    assert_eq!(
        (icmp.msg_type(), icmp.msg_code()),
        (Icmpv4Message::DstUnreachable, 3)
    );
    assert_eq!(&payload[4..8], &[0; 4]);
    assert_eq!(&payload[8..], &datagram[..28]);

    // IPv6: the same, as ICMPv6. A full-sized datagram is quoted only
    // as far as fits in the smallest IPv6 MTU.
    for (payload_len, quoted) in [(1200, 1232), (352, 400)] {
        let sent = udp_packet(
            OS_V6.into(),
            50_001,
            v6.into(),
            443,
            &initial[..payload_len],
        );
        let replies = w.inject(&sent);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].len(), 48 + quoted);
        assert_eq!(protocol(&replies[0]), IpProtocol::Icmpv6);
        let (src, dst, payload) = ip_payload(&replies[0]);
        assert_eq!((src, dst), (v6.into(), OS_V6.into()));
        let (IpAddress::Ipv6(src6), IpAddress::Ipv6(dst6)) = (src, dst) else {
            panic!("not IPv6");
        };
        let icmp = Icmpv6Packet::new_checked(payload).unwrap();
        assert!(icmp.verify_checksum(&src6, &dst6));
        assert_eq!(
            (icmp.msg_type(), icmp.msg_code()),
            (Icmpv6Message::DstUnreachable, 4)
        );
        assert_eq!(&payload[4..8], &[0; 4]);
        assert_eq!(&payload[8..], &sent[..quoted]);
    }

    // Other UDP gets no answer: a datagram to a real address, a DNS
    // query to a resolver that is not the tunnel, and one to multicast.
    let other: IpAddress = Ipv4Addr::new(203, 0, 113, 9).into();
    assert!(
        w.inject(&udp_packet(OS_V4.into(), 50_002, other, 123, b"ntp"))
            .is_empty()
    );
    let query = dns_query(1, "www.example.com", TYPE_A);
    let resolver: IpAddress = Ipv4Addr::new(8, 8, 8, 8).into();
    assert!(
        w.inject(&udp_packet(OS_V4.into(), 50_003, resolver, 53, &query))
            .is_empty()
    );
    let multicast: IpAddress = Ipv4Addr::new(224, 0, 0, 251).into();
    assert!(
        w.inject(&udp_packet(OS_V4.into(), 5353, multicast, 443, b"x"))
            .is_empty()
    );

    let report = w.tunnel.report();
    assert_eq!(report.counters.quic, 4);
    assert_eq!(report.counters.udp, 2);
    assert_eq!(report.counters.of(Reason::Udp), 2);
    let summary: Vec<_> = report
        .recent
        .iter()
        .map(|d| (d.reason, d.host.as_deref(), d.port, d.count))
        .collect();
    assert_eq!(
        summary,
        [
            (Reason::Quic, Some(name), 443, 3),
            (Reason::Udp, None, 123, 1),
            (Reason::Udp, None, 53, 1),
            (Reason::Quic, None, 443, 1),
        ]
    );
}

#[test]
fn only_the_tunnels_own_address_answers_an_echo() {
    let mut w = world();
    let synthetic = w.resolve("www.example.com");
    let echo = |dst: IpAddress| {
        let request = Icmpv4Repr::EchoRequest {
            ident: 7,
            seq_no: 3,
            data: b"hello",
        };
        let mut icmp = vec![0; request.buffer_len()];
        request.emit(
            &mut Icmpv4Packet::new_unchecked(&mut icmp[..]),
            &ChecksumCapabilities::default(),
        );
        ip_packet(OS_V4.into(), dst, IpProtocol::Icmp, &icmp)
    };
    let dns: IpAddress = w.config.dns_address_v4.into();
    let replies = w.inject(&echo(dns));
    assert_eq!(replies.len(), 1);
    let (src, dst, payload) = ip_payload(&replies[0]);
    assert_eq!((src, dst), (dns, OS_V4.into()));
    let icmp = Icmpv4Packet::new_checked(payload).unwrap();
    assert_eq!(
        Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).unwrap(),
        Icmpv4Repr::EchoReply {
            ident: 7,
            seq_no: 3,
            data: b"hello"
        }
    );
    assert!(w.inject(&echo(synthetic.into())).is_empty());
    assert_eq!(w.tunnel.report().counters.ignored, 1);
}

#[test]
fn an_embedder_that_does_not_read_stalls_the_application() {
    let mut w = world();
    let (socket, flow, hello) = w.open("upload.example.com", 443);
    w.tunnel.flow_connected(flow);
    let upload = noise(400_000, 31);
    let mut sent = 0;
    let mut push = |w: &mut World| {
        let s = w.socket(socket);
        if sent < upload.len() && s.can_send() {
            sent += s.send_slice(&upload[sent..]).unwrap();
        }
        sent
    };

    // The embedder takes nothing. The application fills the tunnel's
    // receive buffer and its own send buffer, and then can send no more,
    // however long it waits.
    for _ in 0..3_000 {
        push(&mut w);
        w.step();
    }
    let stalled_at = push(&mut w);
    let held_by_tunnel = w.config.flow_recv_buffer;
    let held_by_application = w.socket(socket).send_capacity();
    assert!(stalled_at <= held_by_tunnel + held_by_application);
    assert!(stalled_at < upload.len());
    assert!(!w.socket(socket).can_send());
    let before = w.now;
    for _ in 0..3_000 {
        push(&mut w);
        w.step();
    }
    assert!(
        w.now - before > 60 * SECOND,
        "the stall was not held for long"
    );
    assert_eq!(push(&mut w), stalled_at);
    // The flow survived the wait: a full window is not a dead peer.
    assert_eq!(w.tunnel.report().flows, 1);
    // One notice was given for the waiting bytes, not one per segment.
    assert_eq!(count(&w, &Event::FlowReadable { flow }), 1);

    // The tunnel holds no more than its buffer.
    let mut got = w.recv_all(flow);
    assert!(got.len() <= held_by_tunnel);
    assert!(got.len() >= held_by_tunnel - w.config.mtu);

    // Reading lets the rest through, unchanged.
    w.run_until("upload", |w| {
        push(w);
        got.extend(w.recv_all(flow));
        got.len() == hello.len() + upload.len()
    });
    assert!(got[..hello.len()] == hello[..]);
    assert!(got[hello.len()..] == upload[..]);
}

#[test]
fn an_application_that_does_not_read_stalls_the_embedder() {
    let mut w = world();
    let addr = w.resolve("download.example.com");
    let socket = w.connect_with_buffers(addr, 443, 8_192, 8_192);
    w.run_until("connect", |w| w.socket(socket).may_send());
    w.socket(socket)
        .send_slice(&client_hello(Some("download.example.com")))
        .unwrap();
    w.run_until("opened", |w| opened(w) == 1);
    let flow = w.events[0].flow();
    w.recv_all(flow);
    w.tunnel.flow_connected(flow);

    // The application reads nothing. The embedder offers bytes until the
    // tunnel has taken none for a long time.
    let download = noise(300_000, 41);
    let mut sent = 0;
    let mut refusals = 0;
    while refusals < 2_000 {
        let taken = w.tunnel.flow_send(flow, &download[sent..]);
        sent += taken;
        refusals = if taken == 0 { refusals + 1 } else { 0 };
        w.step();
    }
    // The tunnel took what fits in its send buffer and the application's
    // receive buffer, and no more.
    assert!(sent <= w.config.flow_send_buffer + 8_192);
    assert!(sent >= w.config.flow_send_buffer);
    assert_eq!(w.tunnel.flow_send(flow, &download[sent..]), 0);
    assert_eq!(w.tunnel.report().flows, 1);

    // No room, no notice.
    let seen = w.events.len();
    w.run(500);
    assert_eq!(&w.events[seen..], &[]);

    // The application reads. The embedder is told there is room, once.
    let mut got = w.app_read(socket);
    w.run_until("writable", |w| {
        got.extend(w.app_read(socket));
        w.events[seen..].contains(&Event::FlowWritable { flow })
    });
    assert_eq!(&w.events[seen..], &[Event::FlowWritable { flow }]);
    let taken = w.tunnel.flow_send(flow, &download[sent..]);
    assert!(taken >= w.config.flow_send_buffer / 4);
    sent += taken;

    w.run_until("download", |w| {
        sent += w.tunnel.flow_send(flow, &download[sent..]);
        got.extend(w.app_read(socket));
        got.len() == download.len()
    });
    assert!(got == download);
}

#[test]
fn flows_beyond_the_bound_are_refused_not_queued() {
    let mut w = World::new(Config {
        max_flows: 3,
        ..Config::default()
    });
    let mut flows: Vec<FlowId> = Vec::new();
    for i in 0..3 {
        flows.push(w.open(&format!("host{i}.example"), 443).1);
    }
    let addr = w.resolve("one-too-many.example");
    let socket = w.connect(addr, 443);
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    // Nothing of it remains to be let in later.
    w.run(2_000);
    let report = w.tunnel.report();
    assert_eq!(report.flows, 3);
    assert_eq!(opened(&w), 3);
    assert_eq!(report.counters.too_many_flows, 1);
    let drop = dropped(&w, Reason::TooManyFlows);
    assert_eq!(
        (drop.host.as_deref(), drop.port),
        (Some("one-too-many.example"), 443)
    );

    // A place that comes free can be taken.
    w.tunnel.flow_end(flows[0], End::Reset);
    w.run_until("flow gone", |w| w.tunnel.report().flows == 2);
    w.open("one-too-many.example", 443);
    assert_eq!(w.tunnel.report().flows, 3);
}

#[test]
fn a_flow_with_no_hello_is_dropped_after_the_wait() {
    let mut w = world();
    let addr = w.resolve("silent.example.com");
    // One application sends nothing; another sends the start of a
    // ClientHello and stops.
    let silent = w.connect(addr, 443);
    let partial = w.connect(addr, 443);
    let start = w.now;
    w.run_until("connect", |w| {
        w.socket(silent).may_send() && w.socket(partial).may_send()
    });
    let hello = client_hello(Some("silent.example.com"));
    w.socket(partial).send_slice(&hello[..40]).unwrap();

    w.run_until("nine seconds", |w| w.now >= start + 9 * SECOND);
    assert_eq!(w.socket(silent).state(), State::Established);
    assert_eq!(w.socket(partial).state(), State::Established);
    assert_eq!(w.tunnel.report().flows, 2);

    w.run_until("reset", |w| {
        w.socket(silent).state() == State::Closed && w.socket(partial).state() == State::Closed
    });
    assert!(w.now < start + 11 * SECOND, "took {}", w.now - start);
    w.run_until("flows gone", |w| w.tunnel.report().flows == 0);
    assert_eq!(opened(&w), 0);
    let drop = dropped(&w, Reason::NotTls);
    assert_eq!(
        (drop.host.as_deref(), drop.port, drop.count),
        (Some("silent.example.com"), 443, 2)
    );
}

#[test]
fn a_hello_larger_than_the_bound_is_refused() {
    let mut w = World::new(Config {
        hello_max_bytes: 600,
        ..Config::default()
    });
    let addr = w.resolve("www.example.com");
    let socket = w.connect(addr, 443);
    w.run_until("connect", |w| w.socket(socket).may_send());
    // A ClientHello that declares 5,000 bytes is refused from its header.
    let mut hello = client_hello(Some("www.example.com"));
    hello[3..5].copy_from_slice(&5_004u16.to_be_bytes());
    hello[6..9].copy_from_slice(&[0, 0x13, 0x88]);
    w.socket(socket).send_slice(&hello[..20]).unwrap();
    let start = w.now;
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    assert_eq!(w.tunnel.report().counters.not_tls, 1);
    assert!(w.now - start < SECOND / 100, "took {}", w.now - start);
}

#[test]
fn ipv6_works_for_dns_and_flows() {
    let mut w = world();
    let name = "v6.example.com";
    let reply = w.query(name, TYPE_AAAA, true).unwrap();
    assert_eq!((reply.rcode, reply.answers.len()), (0, 1));
    let addr = reply.answers[0];
    assert!(in_v6_range(addr));
    // An A query over IPv6 works too.
    assert!(in_v4_range(w.query(name, TYPE_A, true).unwrap().answers[0]));

    let (socket, flow, hello) = w.open_at(addr, name, 443);
    assert_eq!(w.recv_all(flow), hello);
    w.tunnel.flow_connected(flow);
    w.exchange(socket, flow, &noise(100_000, 51), &noise(100_000, 52));

    w.socket(socket).close();
    w.run_until("closed", |w| w.saw(|e| *e == Event::FlowClosed { flow }));
    w.run_until("flow gone", |w| w.tunnel.report().flows == 0);

    // A refusal over IPv6 is recorded with its name as well.
    let socket = w.connect(addr, 80);
    w.run_until("connect", |w| w.socket(socket).may_send());
    w.socket(socket)
        .send_slice(b"GET / HTTP/1.1\r\n\r\n")
        .unwrap();
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    assert_eq!(dropped(&w, Reason::NotTls).host.as_deref(), Some(name));
}

/// A transfer both ways with packets lost in both directions. Returns
/// the world's transcript hash and the number of packets lost.
fn lossy_transfer() -> (u64, u64) {
    let mut w = world();
    let addr = w.resolve("lossy.example.com");
    w.loss_per_mille = 40;
    let (socket, flow, hello) = w.open_at(addr, "lossy.example.com", 443);
    assert_eq!(w.recv_all(flow), hello);
    w.tunnel.flow_connected(flow);
    w.exchange(socket, flow, &noise(250_000, 61), &noise(250_000, 62));
    w.socket(socket).close();
    w.run_until("closed", |w| w.saw(|e| *e == Event::FlowClosed { flow }));
    w.run_until("flow gone", |w| w.tunnel.report().flows == 0);
    (w.transcript, w.lost)
}

#[test]
fn a_transfer_survives_packet_loss() {
    let (_, lost) = lossy_transfer();
    assert!(lost >= 10, "only {lost} packets were lost");
}

#[test]
fn the_same_calls_give_the_same_packets_and_events() {
    assert_eq!(lossy_transfer(), lossy_transfer());
}

#[test]
fn without_the_tls_check_a_flow_opens_at_once() {
    let mut w = World::new(Config {
        require_tls: false,
        ..Config::default()
    });
    let addr = w.resolve("plain.example.com");
    let socket = w.connect(addr, 8080);
    // The application sends nothing; the flow opens when the handshake
    // completes.
    w.run_until("opened", |w| opened(w) == 1);
    let flow = match &w.events[0] {
        Event::FlowOpened { flow, host, port } => {
            assert_eq!((host.as_str(), *port), ("plain.example.com", 8080));
            *flow
        }
        other => panic!("unexpected event {other:?}"),
    };
    w.tunnel.flow_connected(flow);
    w.exchange(socket, flow, b"PING\r\n", b"PONG\r\n");

    // There is still no flow without a name.
    let socket = w.connect(Ipv4Addr::new(203, 0, 113, 5).into(), 8080);
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    assert_eq!(w.tunnel.report().counters.no_host_name, 1);
}

#[test]
fn a_flow_to_a_real_address_can_take_its_name_from_the_hello() {
    let mut w = World::new(Config {
        sni_for_unmapped: true,
        ..Config::default()
    });
    let real: IpAddr = Ipv4Addr::new(203, 0, 113, 5).into();
    let (_, flow, hello) = w.open_at(real, "direct.example.com", 443);
    assert_eq!(w.recv_all(flow), hello);

    // With no name in the ClientHello there is nothing to connect to.
    let socket = w.connect(real, 443);
    w.run_until("connect", |w| w.socket(socket).may_send());
    w.socket(socket).send_slice(&client_hello(None)).unwrap();
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);
    // A server name that is an address is not a host name.
    let socket = w.connect(real, 443);
    w.run_until("connect", |w| w.socket(socket).may_send());
    w.socket(socket)
        .send_slice(&client_hello(Some("203.0.113.5")))
        .unwrap();
    w.run_until("reset", |w| w.socket(socket).state() == State::Closed);

    assert_eq!(opened(&w), 1);
    assert_eq!(w.tunnel.report().counters.no_host_name, 2);
}

#[test]
fn a_full_packet_queue_stops_the_stack_until_it_is_drained() {
    let mut w = World::new(Config {
        packets_out_max: 4,
        ..Config::default()
    });
    let (socket, flow, _) = w.open("www.example.com", 443);
    w.recv_all(flow);
    w.tunnel.flow_connected(flow);
    let data = noise(30_000, 71);
    assert_eq!(w.tunnel.flow_send(flow, &data), data.len());

    // Nobody takes packets: the queue fills to its bound and stays.
    w.tunnel.tick(w.now);
    w.tunnel.tick(w.now + SECOND);
    assert_eq!(
        w.tunnel
            .next_tick(w.now + SECOND)
            .filter(|&t| t <= w.now + SECOND),
        None
    );
    let mut waiting = 0;
    let before = w.tunnel.report().counters.queue_full;
    // A packet from the operating system is dropped meanwhile.
    w.tunnel
        .handle_packet(&udp_packet(OS_V4.into(), 1, OS_V4.into(), 9, b"x"), w.now);
    assert_eq!(w.tunnel.report().counters.queue_full, before + 1);
    while w.tunnel.poll_packet().is_some() && waiting < 4 {
        waiting += 1;
    }
    assert_eq!(waiting, 4);

    // Taking packets starts it again, and everything arrives.
    let mut got = Vec::new();
    w.run_until("delivery", |w| {
        got.extend(w.app_read(socket));
        got.len() == data.len()
    });
    assert!(got == data);
}

/// Packets from a hostile or broken sender must never stop the tunnel:
/// inside a network extension a panic takes the whole VPN down.
#[test]
fn garbage_is_survived() {
    let mut w = world();
    let (socket, flow, _) = w.open("www.example.com", 443);
    w.tunnel.flow_connected(flow);
    let addr: IpAddress = w.resolve("www.example.com").into();

    // Real packets of each kind, to be damaged.
    let mut seeds = vec![
        udp_packet(
            OS_V4.into(),
            5353,
            w.config.dns_address_v4.into(),
            53,
            &dns_query(1, "a.example", TYPE_A),
        ),
        udp_packet(
            OS_V6.into(),
            5353,
            w.config.dns_address_v6.into(),
            53,
            &dns_query(2, "b.example", TYPE_AAAA),
        ),
        udp_packet(OS_V4.into(), 50_000, addr, 443, &noise(64, 1)),
        ip_packet(
            OS_V4.into(),
            w.config.dns_address_v4.into(),
            IpProtocol::Icmp,
            &[8, 0, 0xf7, 0xff, 0, 0, 0, 0],
        ),
        ip_packet(OS_V4.into(), addr, IpProtocol::Tcp, &noise(40, 2)),
        ip_packet(
            OS_V6.into(),
            w.config.dns_address_v6.into(),
            IpProtocol::Tcp,
            &noise(60, 3),
        ),
    ];
    // And real TCP segments of the open flow, captured from the
    // application's side.
    w.socket(socket).send_slice(&noise(3_000, 4)).unwrap();
    seeds.extend(w.capture_from_os());

    let mut x: u64 = 0x1234_5678_9abc_def1;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..40_000u64 {
        let mut packet = seeds[(next() % seeds.len() as u64) as usize].clone();
        match next() % 4 {
            0 => packet.truncate((next() % (packet.len() as u64 + 1)) as usize),
            1 => packet = noise((next() % 100) as usize, next()),
            _ => {}
        }
        for _ in 0..next() % 4 {
            if !packet.is_empty() {
                let at = (next() % packet.len() as u64) as usize;
                packet[at] = next() as u8;
            }
        }
        w.now += 50;
        w.tunnel.handle_packet(&packet, w.now);
        if round % 7 == 0 {
            w.tunnel.tick(w.now);
            while let Some(out) = w.tunnel.poll_packet() {
                assert!(out.len() <= w.config.mtu);
            }
            while w.tunnel.poll_event().is_some() {}
        }
    }
    let report = w.tunnel.report();
    assert!(report.flows <= w.config.max_flows);
    assert!(report.names <= w.config.names_max);
    assert!(report.recent.len() <= w.config.recent_drops_max);
    assert!(report.counters.ignored > 1_000);
}

#[test]
fn ipv6_answers_can_be_turned_off() {
    let mut world = World::new(Config {
        answer_aaaa: false,
        ..Config::default()
    });
    let v6 = world.query("example.com", TYPE_AAAA, false).unwrap();
    assert_eq!(v6.rcode, 0);
    assert!(v6.answers.is_empty());
    let v4 = world.query("example.com", TYPE_A, false).unwrap();
    assert_eq!(v4.answers.len(), 1);
}
