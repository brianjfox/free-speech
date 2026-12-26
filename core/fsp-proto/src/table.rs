//! Signed routing tables and navigation (whitepaper Sections 5.3 and 5.5,
//! Appendix G.6 and G.9).

use fsp_wire::hash::Sha2;
use fsp_wire::medallion::Medallion;
use fsp_wire::table::{SignedTable, TableEntry};

use crate::crypto::keys::{sign, verify};
use crate::medallion::{BlockHashes, MedallionError, Network, check_position};
use crate::ring::{Address, cmp, distance};

/// Why a routing table was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableError {
    /// The owner's Medallions do not make a valid position.
    Position(MedallionError),
    /// The table names a different owner or founding cycle than the
    /// Medallions presented with it.
    WrongOwner,
    /// The table claims to have been issued before the position existed,
    /// or in the future.
    WrongCycle,
    /// The table lists its owner, lists a Peddler twice, or is not in
    /// order of distance from the owner.
    BadOrder,
    /// The owner's signature, or a listed Peddler's, does not verify.
    BadSignature,
    /// The table cannot be encoded.
    Malformed,
}

/// Signs a table as its owner. The entries must already be in order.
pub fn sign_as_owner(table: &mut SignedTable, owner_secret: &[u8; 32]) -> Result<(), TableError> {
    let digest = table
        .signing_digest::<Sha2>()
        .map_err(|_| TableError::Malformed)?;
    table.owner_signature = sign(owner_secret, &digest);
    Ok(())
}

/// Signs a table as the Peddler listed at `index`.
pub fn sign_as_entry(
    table: &mut SignedTable,
    index: usize,
    entry_secret: &[u8; 32],
) -> Result<(), TableError> {
    let digest = table
        .signing_digest::<Sha2>()
        .map_err(|_| TableError::Malformed)?;
    if table.entry_signatures.len() != table.entries.len() || index >= table.entries.len() {
        return Err(TableError::Malformed);
    }
    table.entry_signatures[index] = sign(entry_secret, &digest);
    Ok(())
}

/// Checks the answer to TABLE_GET at slot `now`: the owner holds a valid
/// position, the table is that position's, it is well ordered, and the
/// owner and every listed Peddler signed it. Returns the owner's address.
///
/// This shows that each listed Peddler agreed to be listed. It does not
/// show that a listed key belongs at its listed address. The customer
/// checks that when it reaches the Peddler, whose founding Medallion must
/// hash to the address and carry the key.
pub fn check_table(
    network: &Network,
    hashes: &dyn BlockHashes,
    founding: &Medallion,
    current: &Medallion,
    table: &SignedTable,
    now: u64,
) -> Result<Address, TableError> {
    let owner =
        check_position(network, hashes, founding, current, now).map_err(TableError::Position)?;
    if table.owner_key != founding.public_key || table.founding_cycle != founding.cycle {
        return Err(TableError::WrongOwner);
    }
    if table.issue_cycle < founding.cycle || table.issue_cycle > network.cycle_of(now) {
        return Err(TableError::WrongCycle);
    }
    check_form(&owner, table)?;
    let digest = table
        .signing_digest::<Sha2>()
        .map_err(|_| TableError::Malformed)?;
    for (entry, signature) in table.entries.iter().zip(&table.entry_signatures) {
        if !verify(&entry.key, &digest, signature) {
            return Err(TableError::BadSignature);
        }
    }
    Ok(owner)
}

/// Checks a table that a Peddler proposes and asks those it lists to
/// sign: everything [`check_table`] checks except the signatures of the
/// listed Peddlers, which are what is being asked for. The table must
/// have been issued in the present cycle or the one before. Returns the
/// owner's address.
pub fn check_proposal(
    network: &Network,
    hashes: &dyn BlockHashes,
    founding: &Medallion,
    current: &Medallion,
    table: &SignedTable,
    now: u64,
) -> Result<Address, TableError> {
    let owner =
        check_position(network, hashes, founding, current, now).map_err(TableError::Position)?;
    if table.owner_key != founding.public_key || table.founding_cycle != founding.cycle {
        return Err(TableError::WrongOwner);
    }
    let cycle = network.cycle_of(now);
    if table.issue_cycle > cycle || table.issue_cycle.saturating_add(1) < cycle {
        return Err(TableError::WrongCycle);
    }
    check_form(&owner, table)?;
    Ok(owner)
}

/// The checks of a table's form that need no key but the owner's: one
/// signature place per entry, entries in order, and the owner's own
/// signature.
fn check_form(owner: &Address, table: &SignedTable) -> Result<(), TableError> {
    let owner = *owner;
    if table.entry_signatures.len() != table.entries.len() {
        return Err(TableError::Malformed);
    }
    // Strictly increasing distance rules out the owner itself (distance
    // zero is never greater than a previous one, and is refused outright
    // below) and any address listed twice.
    let mut previous: Option<Address> = None;
    for entry in &table.entries {
        let d = distance(&owner, &entry.address);
        if d == [0u8; 32] || previous.is_some_and(|p| cmp(&p, &d).is_ge()) {
            return Err(TableError::BadOrder);
        }
        previous = Some(d);
    }
    let digest = table
        .signing_digest::<Sha2>()
        .map_err(|_| TableError::Malformed)?;
    if !verify(&table.owner_key, &digest, &table.owner_signature) {
        return Err(TableError::BadSignature);
    }
    Ok(())
}

/// The next step of a navigation toward `target` from the Peddler at
/// `owner`: the listed Peddler from which the remaining distance to the
/// target is least, if that is less than the distance remaining from the
/// owner. `None` means no listed Peddler is nearer, and the navigation
/// has arrived.
pub fn next_hop<'a>(
    owner: &Address,
    entries: &'a [TableEntry],
    target: &Address,
) -> Option<&'a TableEntry> {
    let remaining = distance(owner, target);
    entries
        .iter()
        .min_by(|a, b| cmp(&distance(&a.address, target), &distance(&b.address, target)))
        .filter(|best| cmp(&distance(&best.address, target), &remaining).is_lt())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::ed25519_public;
    use crate::medallion::generate;
    use crate::ring::forced_connections;
    use fsp_pow::Params;
    use fsp_wire::hash::Sha256;

    struct Chain;

    fn hash_of(cycle: u64) -> [u8; 32] {
        Sha2::hashv(&[b"block", &cycle.to_le_bytes()])
    }

    impl BlockHashes for Chain {
        fn cycle_hash(&self, cycle: u64) -> Option<[u8; 32]> {
            Some(hash_of(cycle))
        }
    }

    fn network() -> Network {
        Network {
            pow: Params::new(48, 5).unwrap(),
            cycle_slots: 150,
            regeneration_slots: 4_000,
        }
    }

    struct Peddler {
        secret: [u8; 32],
        medallion: Medallion,
        address: Address,
    }

    fn market(n: u8) -> Vec<Peddler> {
        (0..n)
            .map(|i| {
                let secret = [i + 1; 32];
                let medallion = generate(&network(), &secret, 10, &hash_of(10)).unwrap();
                let address = medallion.address::<Sha2>().unwrap();
                Peddler {
                    secret,
                    medallion,
                    address,
                }
            })
            .collect()
    }

    fn table_of(market: &[Peddler], owner: usize) -> SignedTable {
        let addresses: Vec<Address> = market.iter().map(|p| p.address).collect();
        let forced = forced_connections(&market[owner].address, &addresses);
        let find = |a: &Address| market.iter().find(|p| p.address == *a).unwrap();
        let mut table = SignedTable {
            owner_key: market[owner].medallion.public_key,
            founding_cycle: 10,
            issue_cycle: 10,
            entries: forced
                .iter()
                .map(|a| TableEntry {
                    address: *a,
                    key: ed25519_public(&find(a).secret),
                })
                .collect(),
            owner_signature: [0; 64],
            entry_signatures: vec![[0; 64]; forced.len()],
        };
        sign_as_owner(&mut table, &market[owner].secret).unwrap();
        for (i, a) in forced.iter().enumerate() {
            sign_as_entry(&mut table, i, &find(a).secret).unwrap();
        }
        table
    }

    const NOW: u64 = 10 * 150 + 20;

    fn checked(
        market: &[Peddler],
        owner: usize,
        table: &SignedTable,
    ) -> Result<Address, TableError> {
        let m = &market[owner].medallion;
        check_table(&network(), &Chain, m, m, table, NOW)
    }

    #[test]
    fn a_properly_signed_table_is_accepted() {
        let market = market(12);
        for owner in 0..market.len() {
            let table = table_of(&market, owner);
            assert!(!table.entries.is_empty());
            assert_eq!(checked(&market, owner, &table), Ok(market[owner].address));
        }
    }

    #[test]
    fn a_table_cannot_be_altered_or_borrowed() {
        let market = market(12);
        let good = table_of(&market, 0);

        // An entry replaced by a Peddler that did not sign.
        let mut t = good.clone();
        t.entries[0].key = ed25519_public(&[0xEE; 32]);
        sign_as_owner(&mut t, &market[0].secret).unwrap();
        assert_eq!(checked(&market, 0, &t), Err(TableError::BadSignature));

        // An entry dropped. The remaining signatures covered the old list.
        let mut t = good.clone();
        t.entries.pop();
        t.entry_signatures.pop();
        sign_as_owner(&mut t, &market[0].secret).unwrap();
        if !t.entries.is_empty() {
            assert_eq!(checked(&market, 0, &t), Err(TableError::BadSignature));
        }

        // Presented by another Peddler as its own.
        assert_eq!(checked(&market, 1, &good), Err(TableError::WrongOwner));

        // Entries out of order.
        if good.entries.len() >= 2 {
            let mut t = good.clone();
            t.entries.swap(0, 1);
            t.entry_signatures.swap(0, 1);
            assert_eq!(checked(&market, 0, &t), Err(TableError::BadOrder));
        }

        // Dated in the future.
        let mut t = good.clone();
        t.issue_cycle = 11;
        assert_eq!(checked(&market, 0, &t), Err(TableError::WrongCycle));

        // From an expired position.
        let m = &market[0].medallion;
        assert_eq!(
            check_table(&network(), &Chain, m, m, &good, 10 * 150 + 4_000),
            Err(TableError::Position(MedallionError::WrongCycle))
        );
    }

    #[test]
    fn navigation_reaches_the_same_peddler_from_anywhere() {
        let market = market(40);
        let tables: Vec<SignedTable> = (0..market.len()).map(|i| table_of(&market, i)).collect();
        let index = |a: &Address| market.iter().position(|p| p.address == *a).unwrap();

        let mut longest = 0;
        for t in 0..50u8 {
            let target = Sha2::hashv(&[b"target", &[t]]);
            // The Peddler from which the distance to the target is least.
            let expected = (0..market.len())
                .min_by(|a, b| {
                    cmp(
                        &distance(&market[*a].address, &target),
                        &distance(&market[*b].address, &target),
                    )
                })
                .unwrap();
            for start in [0usize, 13, 27] {
                let mut at = start;
                let mut hops = 0;
                while let Some(next) = next_hop(&market[at].address, &tables[at].entries, &target) {
                    at = index(&next.address);
                    hops += 1;
                    assert!(hops <= market.len(), "navigation does not end");
                }
                assert_eq!(at, expected, "target {t} from {start}");
                longest = longest.max(hops);
            }
        }
        // About log2(40), which is a little over 5. Allow twice that.
        assert!(longest <= 11, "longest navigation took {longest} hops");
    }
}
