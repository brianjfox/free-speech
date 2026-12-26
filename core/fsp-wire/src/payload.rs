//! Payloads: the plaintext inside a relay cell (Appendix G.5).

use crate::WireError;
use crate::command::Command;

/// Length of a payload before it is sealed.
pub const PAYLOAD_LEN: usize = 1003;
/// Length of a payload's header.
pub const PAYLOAD_HEADER_LEN: usize = 6;
/// Most data one payload can carry.
pub const PAYLOAD_DATA_MAX: usize = PAYLOAD_LEN - PAYLOAD_HEADER_LEN;

/// Flag bit: more fragments of this message follow.
pub const FLAG_MORE: u8 = 0x01;

const KNOWN_FLAGS: u8 = FLAG_MORE;

/// One payload.
#[derive(Clone, PartialEq, Eq)]
pub struct Payload {
    command: Command,
    more: bool,
    stream: u16,
    len: u16,
    data: [u8; PAYLOAD_DATA_MAX],
}

impl core::fmt::Debug for Payload {
    // The data may be a customer's traffic. It must not reach a log.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Payload")
            .field("command", &self.command)
            .field("more", &self.more)
            .field("stream", &self.stream)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Payload {
    /// Builds a payload. Fails if `data` is longer than
    /// [`PAYLOAD_DATA_MAX`].
    pub fn new(command: Command, stream: u16, data: &[u8], more: bool) -> Result<Self, WireError> {
        if data.len() > PAYLOAD_DATA_MAX {
            return Err(WireError::TooLong);
        }
        let mut buf = [0u8; PAYLOAD_DATA_MAX];
        buf[..data.len()].copy_from_slice(data);
        Ok(Self {
            command,
            more,
            stream,
            len: data.len() as u16,
            data: buf,
        })
    }

    /// The command.
    pub fn command(&self) -> Command {
        self.command
    }

    /// Whether more fragments of the same message follow.
    pub fn more(&self) -> bool {
        self.more
    }

    /// The stream number, or 0.
    pub fn stream(&self) -> u16 {
        self.stream
    }

    /// The data in use.
    pub fn data(&self) -> &[u8] {
        &self.data[..self.len as usize]
    }

    /// Encodes the payload. Unused data bytes are zero.
    pub fn encode(&self) -> [u8; PAYLOAD_LEN] {
        let mut out = [0u8; PAYLOAD_LEN];
        out[0] = self.command.code();
        out[1] = if self.more { FLAG_MORE } else { 0 };
        out[2..4].copy_from_slice(&self.stream.to_le_bytes());
        out[4..6].copy_from_slice(&self.len.to_le_bytes());
        out[PAYLOAD_HEADER_LEN..].copy_from_slice(&self.data);
        out
    }

    /// Decodes a payload.
    ///
    /// Rejects an unknown command, undefined flag bits, a length beyond the
    /// data area, and unused data bytes that are not zero.
    pub fn decode(bytes: &[u8; PAYLOAD_LEN]) -> Result<Self, WireError> {
        let command = Command::try_from(bytes[0])?;
        let flags = bytes[1];
        if flags & !KNOWN_FLAGS != 0 {
            return Err(WireError::UnknownFlags(flags & !KNOWN_FLAGS));
        }
        let stream = u16::from_le_bytes([bytes[2], bytes[3]]);
        let len = u16::from_le_bytes([bytes[4], bytes[5]]);
        if len as usize > PAYLOAD_DATA_MAX {
            return Err(WireError::LengthOutOfRange);
        }
        let mut data = [0u8; PAYLOAD_DATA_MAX];
        data.copy_from_slice(&bytes[PAYLOAD_HEADER_LEN..]);
        if data[len as usize..].iter().any(|&b| b != 0) {
            return Err(WireError::NonZeroPadding);
        }
        Ok(Self {
            command,
            more: flags & FLAG_MORE != 0,
            stream,
            len,
            data,
        })
    }
}

/// Splits a message into consecutive payloads with the same command and
/// stream, the fragment flag set on all but the last.
///
/// An empty message yields one payload with no data.
pub fn fragments<'a>(command: Command, stream: u16, message: &'a [u8]) -> Fragments<'a> {
    Fragments {
        command,
        stream,
        rest: message,
        done: false,
    }
}

/// Iterator returned by [`fragments`].
#[derive(Debug, Clone)]
pub struct Fragments<'a> {
    command: Command,
    stream: u16,
    rest: &'a [u8],
    done: bool,
}

impl Iterator for Fragments<'_> {
    type Item = Payload;

    fn next(&mut self) -> Option<Payload> {
        if self.done {
            return None;
        }
        let take = self.rest.len().min(PAYLOAD_DATA_MAX);
        let (head, tail) = self.rest.split_at(take);
        self.rest = tail;
        let more = !tail.is_empty();
        self.done = !more;
        // `head` is at most PAYLOAD_DATA_MAX bytes, so this cannot fail.
        Payload::new(self.command, self.stream, head, more).ok()
    }
}

/// Reassembles a message from its fragments.
///
/// One reassembler serves one direction of one session. Payloads must be
/// pushed in the order they were received. The size limit bounds what a
/// peer can make the receiver allocate.
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct Reassembler {
    limit: usize,
    partial: Option<Partial>,
}

#[cfg(feature = "alloc")]
#[derive(Debug)]
struct Partial {
    command: Command,
    stream: u16,
    bytes: alloc::vec::Vec<u8>,
}

/// A complete message.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The command.
    pub command: Command,
    /// The stream number, or 0.
    pub stream: u16,
    /// The message's data.
    pub data: alloc::vec::Vec<u8>,
}

#[cfg(feature = "alloc")]
impl Reassembler {
    /// Creates a reassembler that refuses messages longer than `limit`
    /// bytes.
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            partial: None,
        }
    }

    /// Whether a message is partly assembled.
    pub fn in_progress(&self) -> bool {
        self.partial.is_some()
    }

    /// Adds one payload. Returns the message if this payload completes it.
    ///
    /// On any error the partial message is discarded.
    pub fn push(&mut self, payload: &Payload) -> Result<Option<Message>, WireError> {
        let mut partial = match self.partial.take() {
            Some(p) => {
                if p.command != payload.command() || p.stream != payload.stream() {
                    return Err(WireError::FragmentMismatch);
                }
                p
            }
            None => Partial {
                command: payload.command(),
                stream: payload.stream(),
                bytes: alloc::vec::Vec::new(),
            },
        };
        if partial.bytes.len() + payload.data().len() > self.limit {
            return Err(WireError::MessageTooLarge);
        }
        partial.bytes.extend_from_slice(payload.data());
        if payload.more() {
            self.partial = Some(partial);
            Ok(None)
        } else {
            Ok(Some(Message {
                command: partial.command,
                stream: partial.stream,
                data: partial.bytes,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_those_of_the_whitepaper() {
        assert_eq!(PAYLOAD_LEN, 1003);
        assert_eq!(PAYLOAD_DATA_MAX, 997);
        // A sealed payload is 16 bytes longer and fills a cell body exactly.
        assert_eq!(PAYLOAD_LEN + 16, crate::cell::CELL_BODY_LEN);
    }

    #[test]
    fn payload_round_trips() {
        let p = Payload::new(Command::Data, 0x0201, b"hello", true).unwrap();
        let bytes = p.encode();
        assert_eq!(&bytes[..6], &[0x11, 0x01, 0x01, 0x02, 5, 0]);
        assert_eq!(&bytes[6..11], b"hello");
        assert!(bytes[11..].iter().all(|&b| b == 0));
        let q = Payload::decode(&bytes).unwrap();
        assert_eq!(q, p);
        assert_eq!(q.data(), b"hello");
        assert!(q.more());
        assert_eq!(q.stream(), 0x0201);
    }

    #[test]
    fn full_payload_round_trips() {
        let data = [0x5A; PAYLOAD_DATA_MAX];
        let p = Payload::new(Command::Data, 1, &data, false).unwrap();
        assert_eq!(Payload::decode(&p.encode()).unwrap().data(), &data[..]);
    }

    #[test]
    fn oversized_data_is_refused() {
        let data = [0u8; PAYLOAD_DATA_MAX + 1];
        assert_eq!(
            Payload::new(Command::Data, 1, &data, false),
            Err(WireError::TooLong)
        );
    }

    #[test]
    fn decode_rejects_malformed_payloads() {
        let good = Payload::new(Command::Probe, 0, &[1, 2, 3], false)
            .unwrap()
            .encode();

        let mut bad = good;
        bad[0] = 0x7E;
        assert_eq!(Payload::decode(&bad), Err(WireError::UnknownCommand(0x7E)));

        let mut bad = good;
        bad[1] = 0x82;
        assert_eq!(Payload::decode(&bad), Err(WireError::UnknownFlags(0x82)));

        let mut bad = good;
        bad[4..6].copy_from_slice(&((PAYLOAD_DATA_MAX + 1) as u16).to_le_bytes());
        assert_eq!(Payload::decode(&bad), Err(WireError::LengthOutOfRange));

        let mut bad = good;
        bad[PAYLOAD_LEN - 1] = 1;
        assert_eq!(Payload::decode(&bad), Err(WireError::NonZeroPadding));
    }

    #[test]
    fn empty_message_is_one_empty_payload() {
        let mut it = fragments(Command::ServicesGet, 0, &[]);
        let p = it.next().unwrap();
        assert!(p.data().is_empty());
        assert!(!p.more());
        assert!(it.next().is_none());
    }

    #[test]
    fn fragment_boundaries() {
        for (len, expected) in [
            (1, 1),
            (PAYLOAD_DATA_MAX - 1, 1),
            (PAYLOAD_DATA_MAX, 1),
            (PAYLOAD_DATA_MAX + 1, 2),
            (2 * PAYLOAD_DATA_MAX, 2),
            (2 * PAYLOAD_DATA_MAX + 1, 3),
        ] {
            extern crate std;
            let message = std::vec![0xC3u8; len];
            let parts: std::vec::Vec<Payload> = fragments(Command::Table, 0, &message).collect();
            assert_eq!(parts.len(), expected, "length {len}");
            for (i, p) in parts.iter().enumerate() {
                assert_eq!(p.more(), i + 1 < parts.len());
                assert_eq!(p.command(), Command::Table);
            }
            let total: usize = parts.iter().map(|p| p.data().len()).sum();
            assert_eq!(total, len);
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn reassembly_restores_the_message() {
        extern crate std;
        let message: std::vec::Vec<u8> = (0..3000u32).map(|i| (i % 253) as u8).collect();
        let mut r = Reassembler::new(4096);
        let mut out = None;
        for p in fragments(Command::Table, 7, &message) {
            assert!(out.is_none());
            out = r.push(&p).unwrap();
        }
        let m = out.unwrap();
        assert_eq!(m.command, Command::Table);
        assert_eq!(m.stream, 7);
        assert_eq!(m.data, message);
        assert!(!r.in_progress());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn reassembly_enforces_its_limit() {
        extern crate std;
        let message = std::vec![0u8; 3000];
        let mut r = Reassembler::new(2000);
        let mut result = Ok(None);
        for p in fragments(Command::Table, 0, &message) {
            result = r.push(&p);
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(WireError::MessageTooLarge));
        assert!(!r.in_progress());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn reassembly_rejects_a_fragment_of_another_message() {
        let mut r = Reassembler::new(4096);
        let first = Payload::new(Command::Table, 0, b"abc", true).unwrap();
        assert_eq!(r.push(&first).unwrap(), None);
        let other = Payload::new(Command::Services, 0, b"def", false).unwrap();
        assert_eq!(r.push(&other), Err(WireError::FragmentMismatch));
        assert!(!r.in_progress());

        let first = Payload::new(Command::Data, 1, b"abc", true).unwrap();
        assert_eq!(r.push(&first).unwrap(), None);
        let other = Payload::new(Command::Data, 2, b"def", false).unwrap();
        assert_eq!(r.push(&other), Err(WireError::FragmentMismatch));
    }
}
