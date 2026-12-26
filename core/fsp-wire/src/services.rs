//! Service descriptors (Appendix G.9).

use alloc::string::String;
use alloc::vec::Vec;

use crate::WireError;
use crate::codec::{Reader, Wire, put_var_bytes};
use crate::contact::{CONTACT_LEN, ContactRecord};
use crate::hash::{Digest, Sha256};
use crate::hostname::{HostName, Pattern, WHITELIST_MAX, port_allowed};
use crate::tags;

/// The service descriptor version this implementation understands.
pub const SERVICES_VERSION: u8 = 1;

/// Role bit: the seller relays.
pub const ROLE_RELAY: u8 = 0x01;
/// Role bit: the seller is a proxy.
pub const ROLE_PROXY: u8 = 0x02;
/// Role bit: the seller accepts unsolicited connections.
pub const ROLE_DIRECT: u8 = 0x04;
/// Role bit: the seller is a proxy with no whitelist.
pub const ROLE_OPEN_PROXY: u8 = 0x08;

const KNOWN_ROLES: u8 = ROLE_RELAY | ROLE_PROXY | ROLE_DIRECT | ROLE_OPEN_PROXY;

/// Most payment programs a descriptor may list.
pub const PROGRAMS_MAX: usize = 8;
/// Most ports one whitelist entry may list.
pub const PORTS_MAX: usize = 16;

/// One whitelist entry: a pattern and the ports allowed for names it
/// matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhitelistEntry {
    /// A host name, or `*.` followed by one. Checked when decoded.
    pub pattern: String,
    /// Ports allowed. Empty means port 443 only.
    pub ports: Vec<u16>,
}

impl WhitelistEntry {
    /// Whether this entry allows a connection to `name` on `port`.
    pub fn allows(&self, name: HostName<'_>, port: u16) -> bool {
        Pattern::parse(self.pattern.as_bytes()).is_ok_and(|p| p.matches(name))
            && port_allowed(&self.ports, port)
    }
}

/// A seller's answer to List Services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDescriptor {
    /// Role bits: see the `ROLE_` constants.
    pub roles: u8,
    /// The seller's continuity key.
    pub continuity_key: [u8; 32],
    /// The Solana account that tickets must name.
    pub recipient: [u8; 32],
    /// Payment programs accepted.
    pub programs: Vec<[u8; 32]>,
    /// Token accepted.
    pub mint: [u8; 32],
    /// Price of relaying, in base units per gibibyte.
    pub relay_price: u64,
    /// Price of proxying, in base units per gibibyte.
    pub proxy_price: u64,
    /// Smallest acceptable face value.
    pub face_value_min: u64,
    /// Largest acceptable face value.
    pub face_value_max: u64,
    /// Smallest acceptable win threshold.
    pub win_prob_min: u64,
    /// Slots that must remain before a ticket's decay start.
    pub min_slots_to_decay: u64,
    /// Slots that must remain before a ticket's expiry.
    pub min_slots_to_expiry: u64,
    /// Penalty escrow the customer's deposit must hold.
    pub min_escrow: u64,
    /// Cells the seller will carry beyond what has been paid for.
    pub credit_limit: u32,
    /// Present if and only if the seller is directly reachable.
    pub contact: Option<ContactRecord>,
    /// Empty unless the seller is a proxy that is not open.
    pub whitelist: Vec<WhitelistEntry>,
    /// Signature over [`ServiceDescriptor::signing_digest`].
    pub signature: [u8; 64],
}

impl ServiceDescriptor {
    /// Whether the given role bit is set.
    pub fn has_role(&self, role: u8) -> bool {
        self.roles & role != 0
    }

    /// Checks the rules that tie the fields to one another.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.roles & !KNOWN_ROLES != 0 {
            return Err(WireError::UnknownFlags(self.roles & !KNOWN_ROLES));
        }
        let proxy = self.has_role(ROLE_PROXY);
        let open = self.has_role(ROLE_OPEN_PROXY);
        if open && !proxy {
            return Err(WireError::InvalidValue);
        }
        if self.contact.is_some() != self.has_role(ROLE_DIRECT) {
            return Err(WireError::InvalidValue);
        }
        if let Some(contact) = &self.contact
            && contact.continuity_key != self.continuity_key
        {
            return Err(WireError::InvalidValue);
        }
        if !self.whitelist.is_empty() && (!proxy || open) {
            return Err(WireError::InvalidValue);
        }
        if self.face_value_min > self.face_value_max {
            return Err(WireError::InvalidValue);
        }
        if self.programs.len() > PROGRAMS_MAX || self.whitelist.len() > WHITELIST_MAX {
            return Err(WireError::TooLong);
        }
        for entry in &self.whitelist {
            Pattern::parse(entry.pattern.as_bytes())?;
            if entry.ports.len() > PORTS_MAX {
                return Err(WireError::TooLong);
            }
        }
        Ok(())
    }

    fn write_unsigned(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.validate()?;
        out.push(SERVICES_VERSION);
        out.push(self.roles);
        out.extend_from_slice(&self.continuity_key);
        out.extend_from_slice(&self.recipient);
        out.push(self.programs.len() as u8);
        for p in &self.programs {
            out.extend_from_slice(p);
        }
        out.extend_from_slice(&self.mint);
        for v in [
            self.relay_price,
            self.proxy_price,
            self.face_value_min,
            self.face_value_max,
            self.win_prob_min,
            self.min_slots_to_decay,
            self.min_slots_to_expiry,
            self.min_escrow,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.credit_limit.to_le_bytes());
        match &self.contact {
            Some(c) => put_var_bytes(out, &c.encode())?,
            None => put_var_bytes(out, &[])?,
        }
        out.extend_from_slice(&(self.whitelist.len() as u16).to_le_bytes());
        for entry in &self.whitelist {
            put_var_bytes(out, entry.pattern.as_bytes())?;
            out.push(entry.ports.len() as u8);
            for port in &entry.ports {
                out.extend_from_slice(&port.to_le_bytes());
            }
        }
        Ok(())
    }

    /// What the seller signs: the tagged hash of the fields before the
    /// signature.
    pub fn signing_digest<H: Sha256>(&self) -> Result<Digest, WireError> {
        let mut bytes = Vec::new();
        self.write_unsigned(&mut bytes)?;
        Ok(H::hashv(&[tags::SERVICES, &bytes]))
    }

    /// Whether the seller's policy allows a stream to `name` on `port`.
    ///
    /// An open proxy allows every name. A seller that is not a proxy
    /// allows none.
    pub fn allows(&self, name: HostName<'_>, port: u16) -> bool {
        if !self.has_role(ROLE_PROXY) {
            false
        } else if self.has_role(ROLE_OPEN_PROXY) {
            true
        } else {
            self.whitelist.iter().any(|e| e.allows(name, port))
        }
    }
}

impl Wire for ServiceDescriptor {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.write_unsigned(out)?;
        out.extend_from_slice(&self.signature);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let version = r.u8()?;
        if version != SERVICES_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let roles = r.u8()?;
        let continuity_key = r.array()?;
        let recipient = r.array()?;
        let count = r.u8()? as usize;
        if count > PROGRAMS_MAX {
            return Err(WireError::TooLong);
        }
        let mut programs = Vec::with_capacity(count);
        for _ in 0..count {
            programs.push(r.array()?);
        }
        let mint = r.array()?;
        let relay_price = r.u64()?;
        let proxy_price = r.u64()?;
        let face_value_min = r.u64()?;
        let face_value_max = r.u64()?;
        let win_prob_min = r.u64()?;
        let min_slots_to_decay = r.u64()?;
        let min_slots_to_expiry = r.u64()?;
        let min_escrow = r.u64()?;
        let credit_limit = r.u32()?;
        let contact = match r.var_bytes()? {
            [] => None,
            bytes => {
                let bytes: &[u8; CONTACT_LEN] =
                    bytes.try_into().map_err(|_| WireError::InvalidValue)?;
                Some(ContactRecord::decode(bytes)?)
            }
        };
        let count = r.u16()? as usize;
        if count > WHITELIST_MAX {
            return Err(WireError::TooLong);
        }
        let mut whitelist = Vec::with_capacity(count);
        for _ in 0..count {
            let pattern = r.var_bytes()?;
            Pattern::parse(pattern)?;
            // A pattern that parses is ASCII.
            let pattern =
                String::from_utf8(pattern.to_vec()).map_err(|_| WireError::BadHostName)?;
            let ports_len = r.u8()? as usize;
            if ports_len > PORTS_MAX {
                return Err(WireError::TooLong);
            }
            let mut ports = Vec::with_capacity(ports_len);
            for _ in 0..ports_len {
                ports.push(r.u16()?);
            }
            whitelist.push(WhitelistEntry { pattern, ports });
        }
        let descriptor = Self {
            roles,
            continuity_key,
            recipient,
            programs,
            mint,
            relay_price,
            proxy_price,
            face_value_min,
            face_value_max,
            win_prob_min,
            min_slots_to_decay,
            min_slots_to_expiry,
            min_escrow,
            credit_limit,
            contact,
            whitelist,
            signature: r.array()?,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::string::ToString;

    pub(crate) fn sample() -> ServiceDescriptor {
        ServiceDescriptor {
            roles: ROLE_RELAY | ROLE_PROXY | ROLE_DIRECT,
            continuity_key: [1; 32],
            recipient: [2; 32],
            programs: alloc::vec![[3; 32]],
            mint: [4; 32],
            relay_price: 1_000,
            proxy_price: 2_000,
            face_value_min: 10,
            face_value_max: 1_000_000,
            win_prob_min: 1 << 40,
            min_slots_to_decay: 9_000,
            min_slots_to_expiry: 18_000,
            min_escrow: 5_000_000,
            credit_limit: 4_096,
            contact: Some(ContactRecord {
                continuity_key: [1; 32],
                address: [5; 16],
                port: 443,
                fingerprint: [6; 32],
                knock: [7; 16],
                issued: 123,
                signature: [8; 64],
            }),
            whitelist: alloc::vec![
                WhitelistEntry {
                    pattern: "example.com".to_string(),
                    ports: alloc::vec![],
                },
                WhitelistEntry {
                    pattern: "*.example.org".to_string(),
                    ports: alloc::vec![80, 8443],
                },
            ],
            signature: [9; 64],
        }
    }

    #[test]
    fn round_trip() {
        let d = sample();
        let bytes = d.to_bytes().unwrap();
        assert_eq!(bytes[0], 1);
        assert_eq!(ServiceDescriptor::from_bytes(&bytes).unwrap(), d);
    }

    #[test]
    fn minimal_descriptor_round_trips() {
        let mut d = sample();
        d.roles = ROLE_RELAY;
        d.contact = None;
        d.whitelist.clear();
        d.programs.clear();
        let bytes = d.to_bytes().unwrap();
        assert_eq!(ServiceDescriptor::from_bytes(&bytes).unwrap(), d);
    }

    #[test]
    fn field_rules_are_enforced_both_ways() {
        let cases: [fn(&mut ServiceDescriptor); 8] = [
            |d| d.roles |= 0x10,
            |d| d.roles = ROLE_RELAY | ROLE_DIRECT | ROLE_OPEN_PROXY,
            |d| d.contact = None,
            |d| d.roles &= !ROLE_DIRECT,
            |d| d.continuity_key = [0xEE; 32],
            |d| d.roles |= ROLE_OPEN_PROXY,
            |d| d.face_value_min = d.face_value_max + 1,
            |d| d.whitelist[0].pattern = "Example.com".to_string(),
        ];
        for (i, change) in cases.iter().enumerate() {
            let mut d = sample();
            change(&mut d);
            assert!(d.to_bytes().is_err(), "case {i} encoded");
        }
    }

    #[test]
    fn decoding_checks_the_same_rules() {
        let bytes = sample().to_bytes().unwrap();
        let mut bad = bytes.clone();
        bad[0] = 2;
        assert_eq!(
            ServiceDescriptor::from_bytes(&bad),
            Err(WireError::UnsupportedVersion(2))
        );
        let mut bad = bytes.clone();
        bad[1] |= 0x80;
        assert_eq!(
            ServiceDescriptor::from_bytes(&bad),
            Err(WireError::UnknownFlags(0x80))
        );
        // Clearing the directly-reachable bit leaves a contact record that
        // should not be there.
        let mut bad = bytes.clone();
        bad[1] &= !ROLE_DIRECT;
        assert_eq!(
            ServiceDescriptor::from_bytes(&bad),
            Err(WireError::InvalidValue)
        );
        for cut in [1, 64, 65, bytes.len() / 2] {
            assert!(ServiceDescriptor::from_bytes(&bytes[..bytes.len() - cut]).is_err());
        }
    }

    #[test]
    fn policy() {
        let d = sample();
        let name = |s: &'static str| HostName::parse(s.as_bytes()).unwrap();
        assert!(d.allows(name("example.com"), 443));
        assert!(!d.allows(name("example.com"), 80));
        assert!(!d.allows(name("www.example.com"), 443));
        assert!(d.allows(name("www.example.org"), 80));
        assert!(!d.allows(name("www.example.org"), 443));
        assert!(!d.allows(name("example.org"), 80));

        let mut open = sample();
        open.roles |= ROLE_OPEN_PROXY;
        open.whitelist.clear();
        assert!(open.allows(name("anything.example"), 25));

        let mut relay = sample();
        relay.roles = ROLE_RELAY | ROLE_DIRECT;
        relay.whitelist.clear();
        assert!(!relay.allows(name("example.com"), 443));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn digest_excludes_only_the_signature() {
        use crate::hash::Sha2;
        let d = sample();
        let base = d.signing_digest::<Sha2>().unwrap();
        let mut e = d.clone();
        e.signature = [0; 64];
        assert_eq!(e.signing_digest::<Sha2>().unwrap(), base);
        let mut e = d;
        e.relay_price += 1;
        assert_ne!(e.signing_digest::<Sha2>().unwrap(), base);
    }
}
