//! Arithmetic on the ring of Market addresses (whitepaper Section 5.3).
//!
//! Addresses are integers on a ring of size 2^256. An address is a 32-byte
//! hash, read as a little-endian integer like every other integer in the
//! protocol.

/// A Market address.
pub type Address = [u8; 32];

/// The distance from `a` to `b`: the `d` with `a + d = b` modulo 2^256.
pub fn distance(a: &Address, b: &Address) -> Address {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in 0..32 {
        let diff = b[i] as i16 - a[i] as i16 - borrow;
        out[i] = diff.rem_euclid(256) as u8;
        borrow = (diff < 0) as i16;
    }
    out
}

/// Compares two distances as integers.
pub fn cmp(a: &Address, b: &Address) -> core::cmp::Ordering {
    // Little-endian, so the last byte is the most significant.
    a.iter().rev().cmp(b.iter().rev())
}

/// The target point `e + 2^i` for `i` in `0..256`.
pub fn target_point(e: &Address, i: u8) -> Address {
    let mut out = *e;
    let mut carry = 1u16 << (i % 8);
    for byte in out.iter_mut().skip(i as usize / 8) {
        let sum = *byte as u16 + carry;
        *byte = sum as u8;
        carry = sum >> 8;
        if carry == 0 {
            break;
        }
    }
    out
}

/// The member of `candidates` nearest to `point`: the first one reached
/// going around the ring from the point, which is the point itself if a
/// candidate sits exactly there.
pub fn nearest<'a>(
    point: &Address,
    candidates: impl IntoIterator<Item = &'a Address>,
) -> Option<&'a Address> {
    candidates
        .into_iter()
        .min_by(|a, b| cmp(&distance(point, a), &distance(point, b)))
}

/// The forced connections of the Peddler at `own` in a Market whose other
/// members are `others`: for each of the 256 target points, the member
/// nearest to it. The result has no repeats and never includes `own`. It
/// is in order of distance from `own`.
pub fn forced_connections(own: &Address, others: &[Address]) -> Vec<Address> {
    let mut found: Vec<Address> = Vec::new();
    for i in 0..=255u8 {
        let point = target_point(own, i);
        if let Some(n) = nearest(&point, others.iter().filter(|a| *a != own))
            && !found.contains(n)
        {
            found.push(*n);
        }
    }
    found.sort_by(|a, b| cmp(&distance(own, a), &distance(own, b)));
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cmp::Ordering;

    fn addr(n: u64) -> Address {
        let mut a = [0u8; 32];
        a[..8].copy_from_slice(&n.to_le_bytes());
        a
    }

    #[test]
    fn distance_wraps_around_the_ring() {
        assert_eq!(distance(&addr(5), &addr(12)), addr(7));
        assert_eq!(distance(&addr(5), &addr(5)), addr(0));
        // From 1 back to 0 is the whole ring less one.
        assert_eq!(distance(&addr(1), &addr(0)), [0xFF; 32]);
        let max = [0xFF; 32];
        assert_eq!(distance(&max, &addr(2)), addr(3));
        // a + d(a, b) = b, checked through the reverse distance.
        let (a, b) = (addr(0xDEAD_BEEF), [0x5A; 32]);
        let d = distance(&a, &b);
        let back = distance(&b, &a);
        assert_eq!(distance(&d, &addr(0)), back);
    }

    #[test]
    fn comparison_is_numeric() {
        let mut high = [0u8; 32];
        high[31] = 1;
        assert_eq!(cmp(&addr(u64::MAX), &high), Ordering::Less);
        assert_eq!(cmp(&addr(2), &addr(10)), Ordering::Less);
        assert_eq!(cmp(&addr(256), &addr(255)), Ordering::Greater);
        assert_eq!(cmp(&high, &high), Ordering::Equal);
    }

    #[test]
    fn target_points_are_powers_of_two_away() {
        for i in 0..=255u8 {
            let e = [0xA7; 32];
            let d = distance(&e, &target_point(&e, i));
            let mut expected = [0u8; 32];
            expected[i as usize / 8] = 1 << (i % 8);
            assert_eq!(d, expected, "i = {i}");
        }
        // Carry runs through every byte and off the end.
        assert_eq!(target_point(&[0xFF; 32], 0), addr(0));
    }

    #[test]
    fn nearest_is_the_first_member_at_or_after_the_point() {
        let members = [addr(10), addr(20), addr(30)];
        assert_eq!(nearest(&addr(11), &members), Some(&addr(20)));
        assert_eq!(nearest(&addr(20), &members), Some(&addr(20)));
        assert_eq!(nearest(&addr(31), &members), Some(&addr(10)));
        assert_eq!(nearest(&addr(0), &[]), None);
    }

    #[test]
    fn forced_connections_are_few_distinct_and_exclude_self() {
        use fsp_wire::hash::{Sha2, Sha256};
        let members: Vec<Address> = (0..1000u32)
            .map(|i| Sha2::hashv(&[b"member", &i.to_le_bytes()]))
            .collect();
        let own = members[0];
        let forced = forced_connections(&own, &members);
        assert!(!forced.contains(&own));
        // About log2(1000), which is 10. Certainly far fewer than 256.
        assert!((6..=20).contains(&forced.len()), "{}", forced.len());
        for w in forced.windows(2) {
            assert_eq!(
                cmp(&distance(&own, &w[0]), &distance(&own, &w[1])),
                Ordering::Less
            );
        }
        // The successor of the Peddler itself is always among them.
        let successor = nearest(
            &target_point(&own, 0),
            members.iter().filter(|a| **a != own),
        );
        assert_eq!(forced.first(), successor);
        // A Market of one has none, and of two has exactly the other.
        assert!(forced_connections(&own, &[own]).is_empty());
        assert_eq!(forced_connections(&own, &members[..2]), vec![members[1]]);
    }
}
