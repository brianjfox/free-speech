//! Host names and whitelist patterns (Appendix G.9).
//!
//! A proxy refuses a name that is not in the required form. It never
//! corrects one, because a corrected name could match a whitelist entry
//! that the name as sent would not.

use crate::WireError;

/// Longest host name, in bytes.
pub const HOSTNAME_MAX: usize = 253;
/// Longest label, in bytes.
pub const LABEL_MAX: usize = 63;
/// Most entries a whitelist may hold.
pub const WHITELIST_MAX: usize = 1024;
/// The port an entry with an empty port list allows.
pub const DEFAULT_PORT: u16 = 443;

/// A host name in the form the protocol requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostName<'a>(&'a str);

impl<'a> HostName<'a> {
    /// Checks `bytes` and wraps them.
    ///
    /// A host name is at most 253 bytes of lowercase ASCII letters, digits,
    /// hyphens, and dots, in labels of 1 to 63 bytes, with no trailing dot.
    /// An IP address literal in any notation is not a host name.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, WireError> {
        if bytes.is_empty() || bytes.len() > HOSTNAME_MAX {
            return Err(WireError::BadHostName);
        }
        let mut last: &[u8] = &[];
        for label in bytes.split(|&b| b == b'.') {
            // An empty label covers a leading dot, a trailing dot, and two
            // dots together.
            if label.is_empty() || label.len() > LABEL_MAX {
                return Err(WireError::BadHostName);
            }
            if !label
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(WireError::BadHostName);
            }
            last = label;
        }
        if is_numeric_label(last) {
            return Err(WireError::BadHostName);
        }
        // Every byte was checked to be ASCII.
        core::str::from_utf8(bytes)
            .map(Self)
            .map_err(|_| WireError::BadHostName)
    }

    /// The name.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// Whether software that resolves names would read a name ending in this
/// label as an IPv4 address.
///
/// Address parsers accept decimal, octal, and hexadecimal parts, and fewer
/// than four of them: `127.1`, `0x7f.0.0.1`, and `2130706433` all mean
/// 127.0.0.1 to some resolver. A name is treated as an address when its
/// last label is all digits, or is `0x` followed by hexadecimal digits or
/// by nothing. No top-level domain has that form. IPv6 literals contain
/// colons or brackets and fail the character check before this one.
fn is_numeric_label(label: &[u8]) -> bool {
    if label.iter().all(u8::is_ascii_digit) {
        return true;
    }
    match label.strip_prefix(b"0x") {
        Some(rest) => rest.iter().all(u8::is_ascii_hexdigit),
        None => false,
    }
}

/// A whitelist pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pattern<'a> {
    /// Matches this name only.
    Exact(HostName<'a>),
    /// Matches any name formed by adding one or more labels to the left of
    /// this name. Does not match the name itself.
    Suffix(HostName<'a>),
}

impl<'a> Pattern<'a> {
    /// Parses a pattern: a host name, or `*.` followed by a host name.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, WireError> {
        match bytes.strip_prefix(b"*.") {
            Some(rest) => HostName::parse(rest).map(Self::Suffix),
            None => HostName::parse(bytes).map(Self::Exact),
        }
    }

    /// Whether the pattern matches `name`.
    pub fn matches(&self, name: HostName<'_>) -> bool {
        match self {
            Self::Exact(host) => host.0 == name.0,
            Self::Suffix(host) => name
                .0
                .strip_suffix(host.0)
                .is_some_and(|left| left.ends_with('.')),
        }
    }
}

/// Whether an entry's port list allows `port`. An empty list allows only
/// port 443.
pub fn port_allowed(ports: &[u16], port: u16) -> bool {
    if ports.is_empty() {
        port == DEFAULT_PORT
    } else {
        ports.contains(&port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> bool {
        HostName::parse(s.as_bytes()).is_ok()
    }

    #[test]
    fn accepts_ordinary_names() {
        for s in [
            "example.com",
            "a.b.c.example.com",
            "localhost",
            "xn--bcher-kva.example",
            "3com.com",
            "1.2.3.4.example",
            "a-b.example",
            "0xdeadbeefg.example.org",
            "0xg",
        ] {
            assert!(ok(s), "{s}");
        }
    }

    #[test]
    fn refuses_names_not_in_the_required_form() {
        for s in [
            "",
            ".",
            "example.com.",
            ".example.com",
            "a..b",
            "Example.com",
            "exa_mple.com",
            "exa mple.com",
            "example.com:443",
            "bücher.example",
            "*.example.com",
            "a/b",
            "example.com\0",
        ] {
            assert!(!ok(s), "{s:?}");
        }
    }

    #[test]
    fn refuses_ip_literals_in_any_notation() {
        for s in [
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f.0.0.1",
            "0x7f000001",
            "1.2.3.0x4",
            "example.0x",
            "example.123",
            "::1",
            "[::1]",
            "2001:db8::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!ok(s), "{s:?}");
        }
    }

    #[test]
    fn length_limits() {
        extern crate std;
        use std::string::String;

        let label63 = "a".repeat(63);
        let label64 = "a".repeat(64);
        assert!(ok(&label63));
        assert!(!ok(&label64));
        assert!(ok(&std::format!("{label63}.com")));
        assert!(!ok(&std::format!("{label64}.com")));

        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
        let mut name = String::new();
        for _ in 0..3 {
            name.push_str(&label63);
            name.push('.');
        }
        name.push_str(&"b".repeat(61));
        assert_eq!(name.len(), 253);
        assert!(ok(&name));
        name.push('b');
        assert_eq!(name.len(), 254);
        assert!(!ok(&name));
    }

    fn matches(pattern: &str, name: &str) -> bool {
        Pattern::parse(pattern.as_bytes())
            .unwrap()
            .matches(HostName::parse(name.as_bytes()).unwrap())
    }

    #[test]
    fn exact_patterns_match_only_themselves() {
        assert!(matches("example.com", "example.com"));
        assert!(!matches("example.com", "www.example.com"));
        assert!(!matches("example.com", "notexample.com"));
        assert!(!matches("www.example.com", "example.com"));
    }

    #[test]
    fn suffix_patterns_need_at_least_one_more_label() {
        assert!(matches("*.example.com", "www.example.com"));
        assert!(matches("*.example.com", "a.b.example.com"));
        assert!(!matches("*.example.com", "example.com"));
        assert!(!matches("*.example.com", "notexample.com"));
        assert!(!matches("*.example.com", "example.com.evil.net"));
        assert!(!matches("*.example.com", "www.example.org"));
        assert!(matches("*.com", "example.com"));
    }

    #[test]
    fn there_is_no_other_wildcard() {
        for p in ["*", "*.", "*example.com", "www.*.com", "*.*.com", "**.com"] {
            assert!(Pattern::parse(p.as_bytes()).is_err(), "{p}");
        }
    }

    #[test]
    fn ports() {
        assert!(port_allowed(&[], 443));
        assert!(!port_allowed(&[], 80));
        assert!(port_allowed(&[80, 8443], 80));
        assert!(!port_allowed(&[80, 8443], 443));
    }
}
