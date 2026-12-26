//! The DNS responder's message handling.
//!
//! The tunnel answers every DNS query itself, so that no query leaves the
//! device (PRD TUN-3). This module reads a query and writes a response; it
//! knows nothing of addresses or packets.

use fsp_wire::hostname::HostName;

/// Query type A: an IPv4 address.
pub(crate) const TYPE_A: u16 = 1;
/// Query type AAAA: an IPv6 address.
pub(crate) const TYPE_AAAA: u16 = 28;
/// Query class IN.
pub(crate) const CLASS_IN: u16 = 1;

/// Response code: no error.
pub(crate) const RCODE_NOERROR: u16 = 0;
/// Response code: the server failed.
pub(crate) const RCODE_SERVFAIL: u16 = 2;
/// Response code: the kind of request is not implemented.
pub(crate) const RCODE_NOTIMP: u16 = 4;

const HEADER_LEN: usize = 12;
const FLAG_RESPONSE: u16 = 0x8000;
const FLAG_OPCODE: u16 = 0x7800;
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
const FLAG_RECURSION_AVAILABLE: u16 = 0x0080;
/// Longest name on the wire, counting length bytes and the root label.
const NAME_WIRE_MAX: usize = 255;

/// Names that are never given a synthetic address, with every name under
/// them.
///
/// The first group can only mean something on the local machine or local
/// network, which a proxy on the far side of the chain cannot reach, and
/// `onion` names belong to another network altogether. The last is the
/// name Firefox looks up to learn whether the network wants DNS over HTTPS
/// left off; answering it with no address keeps Firefox on this responder.
/// Without that, Firefox would resolve names itself and connect to real
/// addresses, which the tunnel refuses.
const UNSERVED: [&str; 6] = [
    "localhost",
    "local",
    "invalid",
    "arpa",
    "onion",
    "use-application-dns.net",
];

/// The question from a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Question {
    id: u16,
    flags: u16,
    /// Where the question section ends in the query.
    end: usize,
    /// The queried name in the protocol's host name form (lowercase, no
    /// trailing dot), or `None` if it is not a name the protocol can
    /// carry a connection to.
    pub(crate) host: Option<String>,
    /// The query type.
    pub(crate) qtype: u16,
    /// The query class.
    pub(crate) qclass: u16,
    /// Whether this is a standard query (opcode 0).
    pub(crate) standard: bool,
}

/// Reads the question of a DNS query.
///
/// Returns `None` for anything that is not a well-formed query with
/// exactly one question; such a message gets no answer. Sections after the
/// question (EDNS options, for example) are not read.
pub(crate) fn parse(msg: &[u8]) -> Option<Question> {
    if msg.len() < HEADER_LEN {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let questions = u16::from_be_bytes([msg[4], msg[5]]);
    if flags & FLAG_RESPONSE != 0 || questions != 1 {
        return None;
    }

    let mut name = String::new();
    let mut printable = true;
    let mut pos = HEADER_LEN;
    loop {
        let len = usize::from(*msg.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        // The two high bits mark a compression pointer or a reserved form.
        // Neither belongs in the only name of a query.
        if len > 63 {
            return None;
        }
        let label = msg.get(pos..pos + len)?;
        pos += len;
        if pos - HEADER_LEN + 1 > NAME_WIRE_MAX {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &b in label {
            // A dot inside a label cannot be told from a separator once
            // the name is text, so such a name is not usable as a host.
            printable &= b.is_ascii_graphic() && b != b'.';
            name.push(char::from(b.to_ascii_lowercase()));
        }
    }
    let tail = msg.get(pos..pos + 4)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);

    let host =
        (printable && HostName::parse(name.as_bytes()).is_ok() && !unserved(&name)).then_some(name);
    Some(Question {
        id,
        flags,
        end: pos + 4,
        host,
        qtype,
        qclass,
        standard: flags & FLAG_OPCODE == 0,
    })
}

fn unserved(name: &str) -> bool {
    UNSERVED.iter().any(|suffix| {
        name.strip_suffix(suffix)
            .is_some_and(|head| head.is_empty() || head.ends_with('.'))
    })
}

/// Writes the response to `query`, whose question is `question`.
///
/// With `rdata`, the response has one answer of the question's own type
/// and class. Without, it has none: for `RCODE_NOERROR` that tells the
/// client the name exists and has no record of that type.
pub(crate) fn respond(
    query: &[u8],
    question: &Question,
    rcode: u16,
    ttl: u32,
    rdata: Option<&[u8]>,
) -> Vec<u8> {
    let question_bytes = &query[HEADER_LEN..question.end];
    let mut out = Vec::with_capacity(question.end + 12 + rdata.map_or(0, <[u8]>::len));
    let flags = FLAG_RESPONSE
        | (question.flags & (FLAG_OPCODE | FLAG_RECURSION_DESIRED))
        | FLAG_RECURSION_AVAILABLE
        | (rcode & 0x000f);
    out.extend_from_slice(&question.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&u16::from(rdata.is_some()).to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    // The question goes back byte for byte, so a client that randomizes
    // the case of its query sees the same case in the answer.
    out.extend_from_slice(question_bytes);
    if let Some(rdata) = rdata {
        // A pointer to the name in the question, at offset 12.
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&question.qtype.to_be_bytes());
        out.extend_from_slice(&question.qclass.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        // Callers pass 4 or 16 bytes.
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.').filter(|l| !l.is_empty()) {
            q.push(u8::try_from(label.len()).unwrap());
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn reads_a_question() {
        let q = parse(&query("WWW.Example.com", TYPE_A)).unwrap();
        assert_eq!(q.host.as_deref(), Some("www.example.com"));
        assert_eq!((q.qtype, q.qclass, q.standard), (TYPE_A, CLASS_IN, true));
    }

    #[test]
    fn names_the_protocol_cannot_carry_have_no_host() {
        for name in [
            "",
            "_dmarc.example.com",
            "printer.local",
            "localhost",
            "1.0.0.127.in-addr.arpa",
            "use-application-dns.net",
            "abc.onion",
            "10.0.0.1",
        ] {
            assert_eq!(parse(&query(name, TYPE_A)).unwrap().host, None, "{name}");
        }
        // A name that only ends in the same letters is served.
        assert!(parse(&query("notlocal", TYPE_A)).unwrap().host.is_some());
        // A label with a dot in it is not the name its text would suggest.
        let mut dotted = query("a.b", TYPE_A);
        dotted.splice(12..16, [3, b'a', b'.', b'b']);
        assert_eq!(parse(&dotted).unwrap().host, None);
    }

    #[test]
    fn malformed_queries_are_not_parsed() {
        let good = query("example.com", TYPE_A);
        for cut in 0..good.len() {
            assert_eq!(parse(&good[..cut]), None, "cut {cut}");
        }
        let mut response = good.clone();
        response[2] |= 0x80;
        assert_eq!(parse(&response), None);
        let mut two = good.clone();
        two[5] = 2;
        assert_eq!(parse(&two), None);
        let mut pointer = good.clone();
        pointer[12] = 0xc0;
        assert_eq!(parse(&pointer), None);
        // A name longer than 255 bytes on the wire.
        let long = query(&["a".repeat(63).as_str(); 5].join("."), TYPE_A);
        assert_eq!(parse(&long), None);
    }

    #[test]
    fn a_response_echoes_the_question_and_carries_the_answer() {
        let q = query("ExAmPlE.com", TYPE_A);
        let question = parse(&q).unwrap();
        let r = respond(&q, &question, RCODE_NOERROR, 30, Some(&[198, 19, 0, 1]));
        assert_eq!(&r[..4], &[0x12, 0x34, 0x81, 0x80]);
        assert_eq!(&r[4..12], &[0, 1, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&r[12..q.len()], &q[12..]);
        assert_eq!(
            &r[q.len()..],
            &[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 198, 19, 0, 1]
        );
        let empty = respond(&q, &question, RCODE_SERVFAIL, 30, None);
        assert_eq!(&empty[2..8], &[0x81, 0x82, 0, 1, 0, 0]);
        assert_eq!(empty.len(), q.len());
    }
}
