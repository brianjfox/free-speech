//! Connectivity-check credentials for direct connection (Appendix G.2).
//!
//! Both ends compute these from the knock value in a contact record:
//!
//! ```text
//! Peddler ufrag = hex_16(h("FSP1/ice-ufrag" || knock))
//! Peddler pwd   = hex_32(h("FSP1/ice-pwd"   || knock))
//! client  ufrag = u, 16 random hexadecimal characters chosen by the client
//! client  pwd   = hex_32(h("FSP1/ice-client" || knock || u))
//! ```
//!
//! Hexadecimal digits are lowercase, and `u` is hashed as the 16 ASCII bytes
//! that appear on the wire. The whitepaper does not state either point; this
//! is the reading the trial used.

use fsp_wire::hash::{Digest, Sha2, Sha256};
use fsp_wire::tags;

/// Length of a knock value.
pub const KNOCK_LEN: usize = 16;
/// Length of a user name fragment, in characters.
pub const UFRAG_LEN: usize = 16;
/// Length of a password, in characters.
pub const PWD_LEN: usize = 32;

/// A user name fragment and password for connectivity checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceCredentials {
    /// User name fragment.
    pub ufrag: String,
    /// Password.
    pub pwd: String,
}

/// Returns the credentials of the Peddler that published `knock`.
pub fn peddler(knock: &[u8; KNOCK_LEN]) -> IceCredentials {
    IceCredentials {
        ufrag: hex_prefix(&Sha2::hashv(&[tags::ICE_UFRAG, knock]), UFRAG_LEN),
        pwd: hex_prefix(&Sha2::hashv(&[tags::ICE_PWD, knock]), PWD_LEN),
    }
}

/// Returns the credentials of a client that chose the user name fragment
/// `ufrag`, or `None` if `ufrag` is not 16 lowercase hexadecimal characters.
pub fn client(knock: &[u8; KNOCK_LEN], ufrag: &str) -> Option<IceCredentials> {
    if !is_client_ufrag(ufrag) {
        return None;
    }
    let digest = Sha2::hashv(&[tags::ICE_CLIENT, knock, ufrag.as_bytes()]);
    Some(IceCredentials {
        ufrag: ufrag.to_owned(),
        pwd: hex_prefix(&digest, PWD_LEN),
    })
}

/// Tells whether `ufrag` has the form of a client user name fragment: 16
/// lowercase hexadecimal characters.
pub fn is_client_ufrag(ufrag: &str) -> bool {
    ufrag.len() == UFRAG_LEN
        && ufrag
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Formats `random` as a client user name fragment.
pub fn client_ufrag_from(random: [u8; UFRAG_LEN / 2]) -> String {
    let mut out = String::with_capacity(UFRAG_LEN);
    for byte in random {
        push_hex(&mut out, byte);
    }
    out
}

/// The first `chars` hexadecimal characters of `digest`.
fn hex_prefix(digest: &Digest, chars: usize) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        push_hex(&mut out, *byte);
    }
    out.truncate(chars);
    out
}

fn push_hex(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push(char::from(DIGITS[usize::from(byte >> 4)]));
    out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Knock value 00 01 02 .. 0f.
    const KNOCK: [u8; KNOCK_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    // The expected strings were computed outside this crate, with Python's
    // hashlib, from the formulas in Appendix G.2.

    #[test]
    fn peddler_credentials_are_pinned() {
        let creds = peddler(&KNOCK);
        assert_eq!(creds.ufrag, "499dbb828b719be8");
        assert_eq!(creds.pwd, "4ad91d131736aff0eb5ceaf3cd561a06");
    }

    #[test]
    fn client_password_is_pinned() {
        let creds = client(&KNOCK, "0123456789abcdef").unwrap();
        assert_eq!(creds.ufrag, "0123456789abcdef");
        assert_eq!(creds.pwd, "4fc005d3942eaf57bfae8d711835f124");
    }

    #[test]
    fn client_password_depends_on_the_fragment_and_the_knock() {
        let a = client(&KNOCK, "0123456789abcdef").unwrap();
        let b = client(&KNOCK, "0123456789abcdee").unwrap();
        assert_ne!(a.pwd, b.pwd);
        let mut other = KNOCK;
        other[0] ^= 1;
        assert_ne!(a.pwd, client(&other, "0123456789abcdef").unwrap().pwd);
        assert_ne!(peddler(&KNOCK), peddler(&other));
    }

    #[test]
    fn malformed_client_fragments_are_refused() {
        for bad in [
            "",
            "0123456789abcde",
            "0123456789abcdef0",
            "0123456789ABCDEF",
            "0123456789abcdeg",
            "0123456789abcde:",
        ] {
            assert!(client(&KNOCK, bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn fragment_from_random_bytes_is_well_formed() {
        let ufrag = client_ufrag_from([0x00, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0xff]);
        assert_eq!(ufrag, "009abcdef01234ff");
        assert!(is_client_ufrag(&ufrag));
    }
}
