//! The table of synthetic addresses.
//!
//! The DNS responder hands out one IPv4 and one IPv6 address per host
//! name, and a flow to either address is a flow to that name. The table
//! lives in memory only (PRD PRV-3) and holds a fixed number of names.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// The table's own name for an entry. Never reused.
pub(crate) type NameId = u64;

struct Entry {
    name: Arc<str>,
    v4: Ipv4Addr,
    v6: Ipv6Addr,
    /// Flows open to this name. An entry with open flows is never evicted,
    /// because its address is in use by a live connection.
    flows: u32,
    /// Position in the order of use; the key of this entry in `by_use`.
    stamp: u64,
}

/// Synthetic addresses, by name and by address.
pub(crate) struct Names {
    max: usize,
    entries: HashMap<NameId, Entry>,
    by_name: HashMap<Arc<str>, NameId>,
    by_v4: HashMap<Ipv4Addr, NameId>,
    by_v6: HashMap<Ipv6Addr, NameId>,
    /// Entries from least to most recently used.
    by_use: BTreeMap<u64, NameId>,
    next_id: NameId,
    next_stamp: u64,
    v4: Pool,
    v6: Pool,
    v4_base: u32,
    v6_base: u128,
    /// Addresses inside the ranges that are never handed out.
    reserved: [IpAddr; 2],
}

/// A cursor over the host numbers of a range.
///
/// Addresses are handed out in rotation rather than lowest-free-first, so
/// that an address released by eviction is not given to another name until
/// the whole range has been used. An application that kept a stale address
/// then most likely reaches no name at all, which is refused cleanly,
/// rather than another name's address.
struct Pool {
    /// Host numbers run from 1 to `last`. Zero (the network address) and
    /// the all-ones number of the range are left out.
    last: u64,
    next: u64,
}

impl Pool {
    fn new(host_bits: u32) -> Self {
        let last = if host_bits >= 64 {
            u64::MAX - 1
        } else {
            (1u64 << host_bits) - 2
        };
        Self { last, next: 1 }
    }

    fn take(&mut self) -> u64 {
        let host = self.next;
        self.next = if host >= self.last { 1 } else { host + 1 };
        host
    }
}

impl Names {
    /// The number of names a range with `host_bits` variable bits can
    /// serve, less the two reserved addresses.
    pub(crate) fn capacity(host_bits: u32) -> u64 {
        Pool::new(host_bits).last.saturating_sub(2)
    }

    pub(crate) fn new(
        max: usize,
        v4: (Ipv4Addr, u8),
        v6: (Ipv6Addr, u8),
        reserved: [IpAddr; 2],
    ) -> Self {
        let v4_bits = 32 - u32::from(v4.1);
        let v6_bits = 128 - u32::from(v6.1);
        let v4_mask = if v4_bits >= 32 {
            0
        } else {
            u32::MAX << v4_bits
        };
        let v6_mask = if v6_bits >= 128 {
            0
        } else {
            u128::MAX << v6_bits
        };
        Self {
            max,
            entries: HashMap::new(),
            by_name: HashMap::new(),
            by_v4: HashMap::new(),
            by_v6: HashMap::new(),
            by_use: BTreeMap::new(),
            next_id: 0,
            next_stamp: 0,
            v4: Pool::new(v4_bits),
            v6: Pool::new(v6_bits),
            v4_base: u32::from(v4.0) & v4_mask,
            v6_base: u128::from(v6.0) & v6_mask,
            reserved,
        }
    }

    /// The addresses that stand for `name`, creating them if needed.
    ///
    /// `name` must already be in canonical form (lowercase, no trailing
    /// dot). Returns `None` when the table is full and every entry has an
    /// open flow.
    pub(crate) fn resolve(&mut self, name: &str) -> Option<(Ipv4Addr, Ipv6Addr)> {
        if let Some(&id) = self.by_name.get(name) {
            self.touch(id);
            let entry = &self.entries[&id];
            return Some((entry.v4, entry.v6));
        }
        if self.entries.len() >= self.max {
            let victim = self
                .by_use
                .values()
                .copied()
                .find(|id| self.entries[id].flows == 0)?;
            self.remove(victim);
        }
        let v4 = loop {
            // The host number fits: the pool was built from at most 32 bits.
            let addr = Ipv4Addr::from(self.v4_base | self.v4.take() as u32);
            if !self.by_v4.contains_key(&addr) && !self.reserved.contains(&IpAddr::V4(addr)) {
                break addr;
            }
        };
        let v6 = loop {
            let addr = Ipv6Addr::from(self.v6_base | u128::from(self.v6.take()));
            if !self.by_v6.contains_key(&addr) && !self.reserved.contains(&IpAddr::V6(addr)) {
                break addr;
            }
        };
        let id = self.next_id;
        self.next_id += 1;
        let stamp = self.next_stamp;
        self.next_stamp += 1;
        let name: Arc<str> = Arc::from(name);
        self.by_name.insert(Arc::clone(&name), id);
        self.by_v4.insert(v4, id);
        self.by_v6.insert(v6, id);
        self.by_use.insert(stamp, id);
        self.entries.insert(
            id,
            Entry {
                name,
                v4,
                v6,
                flows: 0,
                stamp,
            },
        );
        Some((v4, v6))
    }

    /// The entry a synthetic address belongs to, if the address is live.
    pub(crate) fn lookup(&self, addr: IpAddr) -> Option<NameId> {
        match addr {
            IpAddr::V4(a) => self.by_v4.get(&a).copied(),
            IpAddr::V6(a) => self.by_v6.get(&a).copied(),
        }
    }

    /// The host name of an entry.
    pub(crate) fn name(&self, id: NameId) -> Option<&str> {
        self.entries.get(&id).map(|e| &*e.name)
    }

    /// Records that a flow to this name opened. The entry cannot be
    /// evicted until [`Names::release`] is called for the flow.
    pub(crate) fn hold(&mut self, id: NameId) {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.flows += 1;
        }
        self.touch(id);
    }

    /// Records that a flow to this name is gone.
    pub(crate) fn release(&mut self, id: NameId) {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.flows = entry.flows.saturating_sub(1);
        }
    }

    /// The number of names in the table.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn touch(&mut self, id: NameId) {
        if let Some(entry) = self.entries.get_mut(&id) {
            self.by_use.remove(&entry.stamp);
            entry.stamp = self.next_stamp;
            self.next_stamp += 1;
            self.by_use.insert(entry.stamp, id);
        }
    }

    fn remove(&mut self, id: NameId) {
        if let Some(entry) = self.entries.remove(&id) {
            self.by_name.remove(&*entry.name);
            self.by_v4.remove(&entry.v4);
            self.by_v6.remove(&entry.v6);
            self.by_use.remove(&entry.stamp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(max: usize, v4_prefix: u8) -> Names {
        Names::new(
            max,
            (Ipv4Addr::new(198, 19, 0, 0), v4_prefix),
            (Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 0), 64),
            [
                IpAddr::V4(Ipv4Addr::new(198, 19, 0, 2)),
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 2)),
            ],
        )
    }

    #[test]
    fn a_name_keeps_its_addresses() {
        let mut n = names(4, 16);
        let a = n.resolve("a.example").unwrap();
        let b = n.resolve("b.example").unwrap();
        assert_ne!(a, b);
        assert_eq!(n.resolve("a.example"), Some(a));
        assert_eq!(
            n.name(n.lookup(IpAddr::V4(a.0)).unwrap()),
            Some("a.example")
        );
        assert_eq!(
            n.name(n.lookup(IpAddr::V6(b.1)).unwrap()),
            Some("b.example")
        );
    }

    #[test]
    fn reserved_addresses_are_skipped() {
        let mut n = names(4, 16);
        let a = n.resolve("a.example").unwrap();
        let b = n.resolve("b.example").unwrap();
        assert_eq!(a.0, Ipv4Addr::new(198, 19, 0, 1));
        assert_eq!(b.0, Ipv4Addr::new(198, 19, 0, 3));
        assert_eq!(b.1, Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 3));
    }

    #[test]
    fn the_least_recently_used_name_goes_first() {
        let mut n = names(2, 16);
        let a = n.resolve("a.example").unwrap();
        n.resolve("b.example").unwrap();
        // Using `a` again makes `b` the older of the two.
        n.resolve("a.example").unwrap();
        n.resolve("c.example").unwrap();
        assert_eq!(n.len(), 2);
        assert_eq!(n.resolve("a.example"), Some(a));
        assert!(n.by_name.contains_key("c.example"));
        assert!(!n.by_name.contains_key("b.example"));
    }

    #[test]
    fn a_name_with_an_open_flow_is_not_evicted() {
        let mut n = names(2, 16);
        let a = n.resolve("a.example").unwrap();
        let id = n.lookup(IpAddr::V4(a.0)).unwrap();
        n.hold(id);
        n.resolve("b.example").unwrap();
        n.resolve("c.example").unwrap();
        assert_eq!(n.resolve("a.example"), Some(a));
        let d = n.resolve("d.example").unwrap();
        let b = n.lookup(IpAddr::V4(d.0)).unwrap();
        n.hold(b);
        // Both entries are held: a new name cannot be served.
        assert_eq!(n.resolve("e.example"), None);
        n.release(id);
        assert!(n.resolve("e.example").is_some());
        assert_eq!(n.lookup(IpAddr::V4(a.0)), None);
    }

    #[test]
    fn addresses_rotate_through_a_small_range() {
        // A /29 has host numbers 1 through 6; one is reserved.
        let mut n = names(2, 29);
        let mut seen = Vec::new();
        for i in 0..10 {
            seen.push(n.resolve(&format!("{i}.example")).unwrap().0);
        }
        let last: Vec<u8> = seen.iter().map(|a| a.octets()[3]).collect();
        assert_eq!(last, [1, 3, 4, 5, 6, 1, 3, 4, 5, 6]);
    }
}
