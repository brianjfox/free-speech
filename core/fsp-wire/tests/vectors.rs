//! Checks the crate against `testdata/vectors/ticket.json`, which a separate
//! Python implementation generates from the whitepaper.

#![cfg(feature = "sha2")]

use fsp_wire::hash::Sha2;
use fsp_wire::ticket::{self, TICKET_LEN, Ticket};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string {key}"))
}

fn number(v: &Value, key: &str) -> u64 {
    text(v, key).parse().unwrap()
}

#[test]
fn ticket_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/vectors/ticket.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(text(&doc, "tag").as_bytes(), fsp_wire::tags::TICKET);
    let interval = number(&doc, "decay_interval");
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 6);
    let (mut winners, mut losers) = (0, 0);

    for case in cases {
        let name = text(case, "name");
        let wire: [u8; TICKET_LEN] = unhex(text(case, "wire")).try_into().unwrap();
        let rand: [u8; 32] = unhex(text(case, "rand")).try_into().unwrap();
        let t = Ticket::decode(&wire);

        assert_eq!(t.encode(), wire, "{name}: encoding");
        assert_eq!(t.face_value, number(case, "face_value"), "{name}");
        assert_eq!(t.win_prob, number(case, "win_prob"), "{name}");
        assert_eq!(t.decay_start, number(case, "decay_start"), "{name}");
        assert_eq!(t.expiry, number(case, "expiry"), "{name}");
        assert!(t.opens::<Sha2>(&rand), "{name}: commitment");

        let hash = t.hash::<Sha2>();
        assert_eq!(
            hash.to_vec(),
            unhex(text(case, "ticket_hash")),
            "{name}: hash"
        );

        let wins = case["wins"].as_bool().unwrap();
        assert_eq!(t.wins::<Sha2>(&rand), wins, "{name}: win test");
        if wins {
            winners += 1;
        } else {
            losers += 1;
        }

        // The win value pins the byte order of the win test: the ticket
        // wins at exactly this threshold and loses one below it.
        let value = number(case, "win_value");
        assert!(ticket::wins::<Sha2>(&hash, &rand, value), "{name}");
        if value > 0 {
            assert!(!ticket::wins::<Sha2>(&hash, &rand, value - 1), "{name}");
        }

        assert_eq!(
            t.expected_value(),
            number(case, "expected_value"),
            "{name}: expected value"
        );
        for p in case["payouts"].as_array().unwrap() {
            let slot = number(p, "slot");
            assert_eq!(
                ticket::payout_at(t.face_value, t.decay_start, interval, slot),
                number(p, "amount"),
                "{name}: payout at slot {slot}"
            );
        }
    }
    assert!(
        winners > 0 && losers > 0,
        "vectors must cover both outcomes"
    );
}
