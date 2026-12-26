//! Feeds arbitrary bytes to every decoder. None may panic, and whatever
//! decodes must encode back to the same bytes.
//!
//! This runs on the stable toolchain with a fixed seed, so it is repeatable.
//! It is a stand-in for coverage-guided fuzzing, not a replacement for it.

use fsp_wire::cell::{CELL_BODY_LEN, CELL_LEN, Cell, Close, Open, Opened, Ratchet};
use fsp_wire::contact::{CONTACT_LEN, ContactRecord};
use fsp_wire::hostname::{HostName, Pattern};
use fsp_wire::payload::{PAYLOAD_LEN, Payload};
use fsp_wire::ticket::{TICKET_LEN, Ticket};

/// xorshift64*: small, fixed, and good enough to vary every byte.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Fills `buf` in one of several styles, so that structured decoders
    /// are reached more often than uniform noise would reach them.
    fn fill(&mut self, buf: &mut [u8]) {
        let style = self.next() % 6;
        // Styles 4 and 5 are noise followed by zeros, as a short structure
        // in a fixed-size body is.
        let noise_len = match style {
            4 => self.next() as usize % (buf.len() + 1),
            5 => self.next() as usize % 80,
            _ => buf.len(),
        };
        for (i, b) in buf.iter_mut().enumerate() {
            *b = match style {
                0 => self.next() as u8,
                // Mostly zero: nearly passes padding checks.
                1 => {
                    if self.next().is_multiple_of(64) {
                        self.next() as u8
                    } else {
                        0
                    }
                }
                // Small values: plausible kinds, versions, and lengths.
                2 => (self.next() % 8) as u8,
                3 => 0,
                _ if i < noise_len => self.next() as u8,
                _ => 0,
            };
        }
        // Small leading bytes in most styles, where kinds, versions, and
        // the high bytes of lengths are found.
        if style != 0 {
            let lead = self.next() as usize % 9;
            for b in buf.iter_mut().take(lead) {
                *b = (self.next() % 24) as u8;
            }
        }
    }
}

const ROUNDS: usize = 20_000;

#[test]
fn decoders_never_panic_and_round_trip() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut decoded = [0usize; 7];

    for _ in 0..ROUNDS {
        let mut cell = [0u8; CELL_LEN];
        rng.fill(&mut cell);
        if let Ok(c) = Cell::decode(&cell) {
            assert_eq!(c.encode(), cell);
            decoded[0] += 1;
        }

        let mut body = [0u8; CELL_BODY_LEN];
        rng.fill(&mut body);
        if let Ok(open) = Open::decode(&body) {
            assert_eq!(open.encode(), body);
            decoded[1] += 1;
        }
        if let Ok(opened) = Opened::decode(&body) {
            assert_eq!(opened.encode(), body);
            decoded[5] += 1;
        }
        if let Ok(close) = Close::decode(&body) {
            assert_eq!(close.encode(), body);
            decoded[6] += 1;
        }
        if let Ok(ratchet) = Ratchet::decode(&body) {
            assert_eq!(ratchet.encode().unwrap(), body);
            decoded[2] += 1;
        }

        let mut payload = [0u8; PAYLOAD_LEN];
        rng.fill(&mut payload);
        if let Ok(p) = Payload::decode(&payload) {
            assert_eq!(p.encode(), payload);
            decoded[3] += 1;
        }

        let mut contact = [0u8; CONTACT_LEN];
        rng.fill(&mut contact);
        if let Ok(c) = ContactRecord::decode(&contact) {
            assert_eq!(c.encode(), contact);
            decoded[4] += 1;
        }

        let mut ticket = [0u8; TICKET_LEN];
        rng.fill(&mut ticket);
        assert_eq!(Ticket::decode(&ticket).encode(), ticket);
    }

    // If a decoder was never reached, the test proved nothing about it.
    for (i, n) in decoded.iter().enumerate() {
        assert!(*n > 100, "decoder {i} accepted only {n} inputs");
    }
}

#[test]
fn name_parsers_never_panic() {
    const ALPHABET: &[u8] = b"abcxyz0189-..*:[]x_A\0\xff ";
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut accepted = 0;

    for _ in 0..ROUNDS {
        let len = (rng.next() % 300) as usize;
        let mut name = vec![0u8; len];
        let noisy = rng.next().is_multiple_of(8);
        for b in name.iter_mut() {
            *b = if noisy {
                rng.next() as u8
            } else {
                // Mostly letters and dots, with the odd troublesome byte.
                let pick = if rng.next().is_multiple_of(16) {
                    rng.next() as usize % ALPHABET.len()
                } else {
                    rng.next() as usize % 13
                };
                ALPHABET[pick]
            };
        }
        if let Ok(host) = HostName::parse(&name) {
            assert_eq!(host.as_str().as_bytes(), &name[..]);
            accepted += 1;
            if let Ok(pattern) = Pattern::parse(&name) {
                assert!(pattern.matches(host));
            }
        }
        let _ = Pattern::parse(&name);
    }
    assert!(accepted > 0, "no generated name was accepted");
}

/// Arbitrary data under every command: no panic, and whatever decodes
/// encodes back to the same bytes, so no message has two encodings.
#[cfg(feature = "alloc")]
#[test]
fn message_decoder_never_panics_and_is_canonical() {
    use fsp_wire::command::ALL;
    use fsp_wire::message::Message;

    let mut rng = Rng(0xA076_1D64_78BD_642F);
    let mut accepted = 0usize;
    for round in 0..ROUNDS {
        let command = ALL[round % ALL.len()];
        let len = (rng.next() % 700) as usize;
        let mut data = vec![0u8; len];
        rng.fill(&mut data);
        if let Ok(message) = Message::decode(command, &data) {
            assert_eq!(message.command(), command);
            assert_eq!(message.encode().unwrap(), data, "{command:?}");
            accepted += 1;
        }
    }
    assert!(accepted > 100, "only {accepted} messages decoded");
}
