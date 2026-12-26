//! Reading the first bytes of a flow as a TLS ClientHello.
//!
//! The tunnel does not take part in TLS. It reads the greeting only to
//! learn two things before a flow is opened on the chain: that the
//! application is speaking TLS at all, and which server name it asked for.
//! Nothing here checks the cryptographic content of the greeting.

use std::borrow::Cow;

/// The record type of a TLS handshake record.
const RECORD_HANDSHAKE: u8 = 22;
/// The handshake message type of a ClientHello.
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
/// The most bytes a TLS record may carry before encryption.
const RECORD_MAX: usize = 16_384;
/// The shortest possible ClientHello body: version, random, an empty
/// session identifier, one cipher suite, and one compression method.
const HELLO_MIN: usize = 2 + 32 + 1 + 2 + 2 + 1 + 1;

/// What the bytes received so far amount to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Sniff {
    /// A ClientHello may still be arriving. Ask again with more bytes.
    NeedMore,
    /// These bytes are not the start of a TLS connection, and no further
    /// bytes can change that.
    NotTls,
    /// A complete ClientHello, with the server name it carries, in
    /// lowercase, if it carries one.
    Hello {
        /// The name from the server name extension.
        sni: Option<String>,
    },
}

/// Examines the first bytes an application sent on a flow.
///
/// A ClientHello larger than `max` bytes is reported as not TLS, so the
/// caller never has to hold more than `max` bytes to get an answer. The
/// function reports `NotTls` as early as the bytes allow: one byte of an
/// HTTP request is enough.
///
/// A ClientHello may arrive in several TCP segments, and TLS allows it to
/// be split over several handshake records. Both are handled: the answer
/// is `NeedMore` until the whole message is present.
pub(crate) fn sniff(data: &[u8], max: usize) -> Sniff {
    let mut handshake: Cow<'_, [u8]> = Cow::Borrowed(&[]);
    let mut pos = 0;
    loop {
        let rest = &data[pos..];
        if rest.first().is_some_and(|&t| t != RECORD_HANDSHAKE)
            || rest.get(1).is_some_and(|&major| major != 3)
            || rest.get(2).is_some_and(|&minor| minor > 4)
        {
            return Sniff::NotTls;
        }
        if rest.len() < 5 {
            return Sniff::NeedMore;
        }
        let record_len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        if record_len == 0 || record_len > RECORD_MAX {
            return Sniff::NotTls;
        }
        let present = record_len.min(rest.len() - 5);
        let fragment = &rest[5..5 + present];
        if handshake.is_empty() {
            handshake = Cow::Borrowed(fragment);
        } else {
            handshake.to_mut().extend_from_slice(fragment);
        }

        if handshake
            .first()
            .is_some_and(|&t| t != HANDSHAKE_CLIENT_HELLO)
        {
            return Sniff::NotTls;
        }
        if handshake.len() >= 4 {
            let body_len = usize::from(handshake[1]) << 16
                | usize::from(handshake[2]) << 8
                | usize::from(handshake[3]);
            // The record headers count against the bound too, so this
            // check is slightly generous; the caller enforces the exact
            // bound on bytes held.
            if body_len < HELLO_MIN || 4 + body_len > max {
                return Sniff::NotTls;
            }
            if handshake.len() >= 4 + body_len {
                return match parse_hello(&handshake[4..4 + body_len]) {
                    Some(sni) => Sniff::Hello { sni },
                    None => Sniff::NotTls,
                };
            }
        }
        if present < record_len {
            return Sniff::NeedMore;
        }
        pos += 5 + record_len;
    }
}

/// A cursor over bytes that fails instead of reading past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }
}

/// Parses the body of a ClientHello. `None` means the body is malformed;
/// `Some(None)` means it is well formed and names no server.
fn parse_hello(body: &[u8]) -> Option<Option<String>> {
    let mut r = Reader(body);
    r.take(2 + 32)?;
    let session_id = r.u8()?;
    if session_id > 32 {
        return None;
    }
    r.take(session_id)?;
    let suites = r.u16()?;
    if suites == 0 || suites % 2 != 0 {
        return None;
    }
    r.take(suites)?;
    let compression = r.u8()?;
    if compression == 0 {
        return None;
    }
    r.take(compression)?;
    // A ClientHello older than TLS 1.0 extensions ends here.
    if r.0.is_empty() {
        return Some(None);
    }
    let extensions = r.u16()?;
    if extensions != r.0.len() {
        return None;
    }
    let mut sni = None;
    while !r.0.is_empty() {
        let kind = r.u16()?;
        let len = r.u16()?;
        let data = r.take(len)?;
        if kind == 0 {
            // An extension may appear only once (RFC 8446, Section 4.2).
            if sni.is_some() {
                return None;
            }
            sni = Some(parse_server_name(data)?);
        }
    }
    Some(sni)
}

/// Parses a server name extension and returns its host name in lowercase.
fn parse_server_name(data: &[u8]) -> Option<String> {
    let mut r = Reader(data);
    let list = r.u16()?;
    if list != r.0.len() {
        return None;
    }
    let mut host = None;
    while !r.0.is_empty() {
        let kind = r.u8()?;
        let len = r.u16()?;
        let name = r.take(len)?;
        // Host name is the only name type ever defined, and a list may
        // hold one name of each type (RFC 6066, Section 3).
        if kind != 0 || host.is_some() || name.is_empty() || !name.is_ascii() {
            return None;
        }
        host = Some(String::from_utf8(name.to_ascii_lowercase()).ok()?);
    }
    host
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello body with the given extensions block.
    fn body(extensions: &[u8]) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend_from_slice(&[7; 32]);
        b.push(0);
        b.extend_from_slice(&[0, 2, 0x13, 0x01]);
        b.extend_from_slice(&[1, 0]);
        b.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        b.extend_from_slice(extensions);
        b
    }

    fn sni_extension(name: &[u8]) -> Vec<u8> {
        let len = u16::try_from(name.len()).unwrap();
        let mut e = vec![0, 0];
        e.extend_from_slice(&(len + 5).to_be_bytes());
        e.extend_from_slice(&(len + 3).to_be_bytes());
        e.push(0);
        e.extend_from_slice(&len.to_be_bytes());
        e.extend_from_slice(name);
        e
    }

    /// Wraps a handshake body in a handshake header and splits it into
    /// records of at most `record` bytes.
    fn records(body: &[u8], record: usize) -> Vec<u8> {
        let mut message = vec![1];
        message.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        message.extend_from_slice(body);
        let mut out = Vec::new();
        for chunk in message.chunks(record) {
            out.extend_from_slice(&[22, 3, 1]);
            out.extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    fn hello(sni: &str) -> Sniff {
        Sniff::Hello {
            sni: Some(sni.to_string()),
        }
    }

    #[test]
    fn reads_the_server_name_in_lowercase() {
        let bytes = records(&body(&sni_extension(b"Example.COM")), 16_384);
        assert_eq!(sniff(&bytes, 16_384), hello("example.com"));
    }

    #[test]
    fn every_prefix_asks_for_more() {
        let bytes = records(&body(&sni_extension(b"example.com")), 16_384);
        for cut in 0..bytes.len() {
            assert_eq!(sniff(&bytes[..cut], 16_384), Sniff::NeedMore, "cut {cut}");
        }
    }

    #[test]
    fn a_hello_split_over_records_is_read() {
        let bytes = records(&body(&sni_extension(b"example.com")), 7);
        assert_eq!(sniff(&bytes, 16_384), hello("example.com"));
        for cut in 0..bytes.len() {
            assert_eq!(sniff(&bytes[..cut], 16_384), Sniff::NeedMore, "cut {cut}");
        }
    }

    #[test]
    fn a_hello_without_a_name_is_still_a_hello() {
        let padding = [0, 21, 0, 3, 0, 0, 0];
        assert_eq!(
            sniff(&records(&body(&padding), 16_384), 16_384),
            Sniff::Hello { sni: None }
        );
        // No extensions block at all.
        let mut bare = body(&[]);
        bare.truncate(bare.len() - 2);
        assert_eq!(
            sniff(&records(&bare, 16_384), 16_384),
            Sniff::Hello { sni: None }
        );
    }

    #[test]
    fn other_protocols_are_refused_at_the_first_byte() {
        assert_eq!(sniff(b"G", 16_384), Sniff::NotTls);
        assert_eq!(sniff(b"GET / HTTP/1.1\r\n", 16_384), Sniff::NotTls);
        assert_eq!(sniff(b"SSH-2.0-OpenSSH\r\n", 16_384), Sniff::NotTls);
        // A handshake record that is not a ClientHello.
        assert_eq!(sniff(&[22, 3, 3, 0, 4, 2, 0, 0, 0], 16_384), Sniff::NotTls);
        // An SSL 2 greeting.
        assert_eq!(sniff(&[0x80, 0x2e, 1, 0, 2], 16_384), Sniff::NotTls);
    }

    #[test]
    fn a_hello_over_the_bound_is_refused_from_its_header() {
        let bytes = records(&body(&sni_extension(b"example.com")), 16_384);
        assert_eq!(sniff(&bytes[..9], 40), Sniff::NotTls);
    }

    #[test]
    fn malformed_hellos_are_refused() {
        // Extensions length that disagrees with the body.
        let mut bad = body(&sni_extension(b"example.com"));
        let at = bad.len() - sni_extension(b"example.com").len() - 1;
        bad[at] ^= 1;
        assert_eq!(sniff(&records(&bad, 16_384), 16_384), Sniff::NotTls);
        // Two server name extensions.
        let mut twice = sni_extension(b"a.example");
        twice.extend_from_slice(&sni_extension(b"b.example"));
        assert_eq!(
            sniff(&records(&body(&twice), 16_384), 16_384),
            Sniff::NotTls
        );
        // A name that is not ASCII.
        assert_eq!(
            sniff(
                &records(&body(&sni_extension(&[0xff, b'.', b'a'])), 16_384),
                16_384
            ),
            Sniff::NotTls
        );
        // A zero-length record.
        assert_eq!(sniff(&[22, 3, 1, 0, 0], 16_384), Sniff::NotTls);
    }
}
