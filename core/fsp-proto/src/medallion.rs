//! Making and checking Medallions and continuity statements (whitepaper
//! Section 6, Section 5.9, and Appendix C).

use fsp_pow::{Params, Seed, Solution};
use fsp_wire::hash::Sha2;
use fsp_wire::medallion::{ContinuityStatement, Medallion};

use crate::crypto::keys::{ed25519_public, sign, verify};
use crate::ring::Address;

/// The parameters every member of one network agrees on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    /// Equihash parameters.
    pub pow: Params,
    /// Slots in a Medallion cycle. Provisionally 150.
    pub cycle_slots: u64,
    /// Slots a position lasts, counted from the first slot of its founding
    /// cycle. Provisionally 4,000.
    pub regeneration_slots: u64,
}

impl Network {
    /// The cycle that contains `slot`.
    pub fn cycle_of(&self, slot: u64) -> u64 {
        slot / self.cycle_slots
    }

    /// The slot at which a position founded in `founding_cycle` expires.
    pub fn expiry_slot(&self, founding_cycle: u64) -> u64 {
        founding_cycle
            .saturating_mul(self.cycle_slots)
            .saturating_add(self.regeneration_slots)
    }
}

/// Where the block hash of a cycle comes from.
pub trait BlockHashes {
    /// The hash of the first block of `cycle`, if it is known. A verifier
    /// that cannot learn it cannot accept a Medallion for that cycle.
    fn cycle_hash(&self, cycle: u64) -> Option<[u8; 32]>;
}

/// A view of the blockchain: the slot, and the block hash each cycle's
/// Medallions are bound to.
pub trait ChainView: BlockHashes + Send + Sync {
    /// The present slot, or zero if it is not yet known.
    fn slot(&self) -> u64;
}

/// Slots before a position expires at which its holder starts on the
/// next one (whitepaper Section 5.9). Provisional.
pub const HANDOVER_SLOTS: u64 = 600;

impl Network {
    /// The provisional parameters of the whitepaper: a cycle of 150
    /// slots and positions that last 4,000. The whitepaper leaves the
    /// Equihash parameters to testing. Those here, (96, 5), cost about
    /// ten milliseconds and twelve megabytes a Medallion, which keeps no
    /// one out. They stand in until a real cost is chosen.
    pub fn provisional() -> Self {
        Self {
            pow: Params::new(96, 5).expect("valid parameters"),
            cycle_slots: 150,
            regeneration_slots: 4_000,
        }
    }
}

/// The length of the one cycle of a test network, in slots. Longer than
/// any chain will run.
pub const TEST_CYCLE_SLOTS: u64 = 1 << 40;

impl Network {
    /// A network for tests on real machines, in which nothing expires:
    /// there is one cycle, cycle 0, and it does not end. Every member is
    /// given its Medallion and its routing table by whoever sets the
    /// test up, because joining and regeneration are what such a network
    /// leaves out. It must not be used for anything else: positions that
    /// never expire cost an attacker nothing to keep.
    pub fn test(pow: Params) -> Self {
        Self {
            pow,
            cycle_slots: TEST_CYCLE_SLOTS,
            regeneration_slots: 2 * TEST_CYCLE_SLOTS,
        }
    }
}

/// The block hashes of a test network (see [`Network::test`]): one value
/// that its members agree on, for cycle 0. It is not the hash of any
/// block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestHash(pub [u8; 32]);

impl BlockHashes for TestHash {
    fn cycle_hash(&self, cycle: u64) -> Option<[u8; 32]> {
        (cycle == 0).then_some(self.0)
    }
}

impl ChainView for TestHash {
    /// A test network has no slots: it is always cycle 0.
    fn slot(&self) -> u64 {
        0
    }
}

/// Why a Medallion or a position was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MedallionError {
    /// The block hash of the Medallion's cycle is not known.
    UnknownCycle,
    /// The Medallion names a block hash that is not its cycle's.
    WrongBlockHash,
    /// The signature over the block hash does not verify.
    BadSignature,
    /// The solution is malformed or is not a solution.
    BadProofOfWork,
    /// The two Medallions of a position carry different keys.
    KeyMismatch,
    /// The current Medallion is for a cycle before the founding one, or
    /// is not for the present cycle or the one before it.
    WrongCycle,
    /// The position has expired.
    Expired,
    /// A signature of the continuity statement does not verify.
    BadContinuity,
}

/// Makes a Medallion for `cycle`, whose block hash is `block_hash`, under
/// an Ed25519 secret key. This does the proof-of-work and takes as long
/// as the network's parameters make it take.
///
/// Returns `None` if no solution is found for any nonce tried, which the
/// caller treats as bad luck and answers by waiting for the next cycle.
pub fn generate(
    network: &Network,
    secret: &[u8; 32],
    cycle: u64,
    block_hash: &[u8; 32],
) -> Option<Medallion> {
    let public_key = ed25519_public(secret);
    let signature = sign(secret, block_hash);
    let seed = fsp_pow::seed(block_hash, &public_key, &signature);
    let solution = fsp_pow::solve(network.pow, &seed)?;
    Some(Medallion {
        cycle,
        block_hash: *block_hash,
        public_key,
        signature,
        solution: solution.encode(network.pow).ok()?,
    })
}

/// Checks one Medallion: its block hash is the real one for its cycle,
/// its signature verifies, and its solution is a solution.
pub fn check(
    network: &Network,
    hashes: &dyn BlockHashes,
    medallion: &Medallion,
) -> Result<(), MedallionError> {
    let real = hashes
        .cycle_hash(medallion.cycle)
        .ok_or(MedallionError::UnknownCycle)?;
    if real != medallion.block_hash {
        return Err(MedallionError::WrongBlockHash);
    }
    if !verify(
        &medallion.public_key,
        &medallion.block_hash,
        &medallion.signature,
    ) {
        return Err(MedallionError::BadSignature);
    }
    let solution = Solution::decode(network.pow, &medallion.solution)
        .map_err(|_| MedallionError::BadProofOfWork)?;
    let seed = Seed(medallion.seed::<Sha2>());
    if !fsp_pow::verify(network.pow, &seed, &solution) {
        return Err(MedallionError::BadProofOfWork);
    }
    Ok(())
}

/// Checks a position at slot `now`: both Medallions are valid and carry
/// one key, the current one is recent, and the position has not expired.
/// Returns the position's address.
///
/// The current Medallion may be for the present cycle or the one before
/// it. A Peddler cannot have a Medallion for a cycle the moment it
/// begins, since the work takes time.
pub fn check_position(
    network: &Network,
    hashes: &dyn BlockHashes,
    founding: &Medallion,
    current: &Medallion,
    now: u64,
) -> Result<Address, MedallionError> {
    if founding.public_key != current.public_key {
        return Err(MedallionError::KeyMismatch);
    }
    let cycle = network.cycle_of(now);
    if current.cycle < founding.cycle
        || current.cycle > cycle
        || current.cycle.saturating_add(1) < cycle
    {
        return Err(MedallionError::WrongCycle);
    }
    if now >= network.expiry_slot(founding.cycle) {
        return Err(MedallionError::Expired);
    }
    check(network, hashes, founding)?;
    if current != founding {
        check(network, hashes, current)?;
    }
    founding
        .address::<Sha2>()
        .map_err(|_| MedallionError::BadProofOfWork)
}

/// Makes the continuity statement that ties a position to a continuity
/// key.
pub fn continuity_statement(
    continuity_secret: &[u8; 32],
    medallion_secret: &[u8; 32],
    founding_cycle: u64,
) -> ContinuityStatement {
    let medallion_key = ed25519_public(medallion_secret);
    let continuity_key = ed25519_public(continuity_secret);
    ContinuityStatement {
        by_continuity: sign(
            continuity_secret,
            &ContinuityStatement::continuity_message(founding_cycle, &medallion_key),
        ),
        by_medallion: sign(
            medallion_secret,
            &ContinuityStatement::medallion_message(&continuity_key),
        ),
    }
}

/// Checks a continuity statement: the continuity key vouches for this
/// position, and the position's key vouches for the continuity key.
pub fn check_continuity(
    statement: &ContinuityStatement,
    continuity_key: &[u8; 32],
    medallion_key: &[u8; 32],
    founding_cycle: u64,
) -> Result<(), MedallionError> {
    let ok = verify(
        continuity_key,
        &ContinuityStatement::continuity_message(founding_cycle, medallion_key),
        &statement.by_continuity,
    ) && verify(
        medallion_key,
        &ContinuityStatement::medallion_message(continuity_key),
        &statement.by_medallion,
    );
    if ok {
        Ok(())
    } else {
        Err(MedallionError::BadContinuity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fsp_wire::hash::Sha256;

    /// A chain whose block hashes are a function of the cycle number.
    struct Chain;

    fn hash_of(cycle: u64) -> [u8; 32] {
        Sha2::hashv(&[b"block", &cycle.to_le_bytes()])
    }

    impl BlockHashes for Chain {
        fn cycle_hash(&self, cycle: u64) -> Option<[u8; 32]> {
            (cycle < 1_000).then(|| hash_of(cycle))
        }
    }

    fn network() -> Network {
        Network {
            pow: Params::new(48, 5).unwrap(),
            cycle_slots: 150,
            regeneration_slots: 4_000,
        }
    }

    const SECRET: [u8; 32] = [0x61; 32];

    fn make(cycle: u64) -> Medallion {
        generate(&network(), &SECRET, cycle, &hash_of(cycle)).unwrap()
    }

    #[test]
    fn a_generated_medallion_verifies() {
        let m = make(10);
        assert_eq!(check(&network(), &Chain, &m), Ok(()));
        assert_eq!(m.public_key, ed25519_public(&SECRET));
        assert_eq!(m.solution.len(), network().pow.solution_len());
    }

    #[test]
    fn every_part_of_a_medallion_is_checked() {
        let good = make(10);

        let mut m = good.clone();
        m.cycle = 11; // a real cycle, but not the one the hash belongs to
        assert_eq!(
            check(&network(), &Chain, &m),
            Err(MedallionError::WrongBlockHash)
        );

        let mut m = good.clone();
        m.cycle = 5_000;
        assert_eq!(
            check(&network(), &Chain, &m),
            Err(MedallionError::UnknownCycle)
        );

        let mut m = good.clone();
        m.signature[0] ^= 1;
        assert_eq!(
            check(&network(), &Chain, &m),
            Err(MedallionError::BadSignature)
        );

        // Another key cannot take over the proof.
        let mut m = good.clone();
        m.public_key = ed25519_public(&[0x62; 32]);
        m.signature = sign(&[0x62; 32], &m.block_hash);
        assert_eq!(
            check(&network(), &Chain, &m),
            Err(MedallionError::BadProofOfWork)
        );

        let mut m = good.clone();
        let last = m.solution.len() - 2;
        m.solution[last] ^= 0x10;
        assert_eq!(
            check(&network(), &Chain, &m),
            Err(MedallionError::BadProofOfWork)
        );

        let mut m = good.clone();
        m.solution.pop();
        assert_eq!(
            check(&network(), &Chain, &m),
            Err(MedallionError::BadProofOfWork)
        );

        // A proof for one cycle is worth nothing in another.
        let mut m = good;
        m.cycle = 11;
        m.block_hash = hash_of(11);
        m.signature = sign(&SECRET, &m.block_hash);
        assert_eq!(
            check(&network(), &Chain, &m),
            Err(MedallionError::BadProofOfWork)
        );
    }

    #[test]
    fn a_position_has_a_fixed_address_and_a_fixed_life() {
        let net = network();
        let founding = make(10);
        let address = founding.address::<Sha2>().unwrap();
        let start = 10 * 150;

        // In its founding cycle, one Medallion serves as both.
        assert_eq!(
            check_position(&net, &Chain, &founding, &founding, start + 5),
            Ok(address)
        );
        // Later, with a newer Medallion, the address is unchanged.
        let current = make(20);
        let now = 20 * 150 + 7;
        assert_eq!(
            check_position(&net, &Chain, &founding, &current, now),
            Ok(address)
        );
        // The Medallion of the cycle before is still accepted.
        assert_eq!(
            check_position(&net, &Chain, &founding, &current, 21 * 150 + 7),
            Ok(address)
        );
        // Two cycles old is not.
        assert_eq!(
            check_position(&net, &Chain, &founding, &current, 22 * 150),
            Err(MedallionError::WrongCycle)
        );
        // Nor is one from the future, or from before the founding.
        assert_eq!(
            check_position(&net, &Chain, &founding, &current, 19 * 150),
            Err(MedallionError::WrongCycle)
        );
        assert_eq!(
            check_position(&net, &Chain, &current, &founding, now),
            Err(MedallionError::WrongCycle)
        );

        // The position expires 4,000 slots after its founding cycle began.
        let expiry = net.expiry_slot(10);
        assert_eq!(expiry, 5_500);
        let last = make(36); // slot 5,400 to 5,549
        assert_eq!(
            check_position(&net, &Chain, &founding, &last, expiry - 1),
            Ok(address)
        );
        assert_eq!(
            check_position(&net, &Chain, &founding, &last, expiry),
            Err(MedallionError::Expired)
        );
    }

    #[test]
    fn the_two_medallions_of_a_position_must_share_a_key() {
        let founding = make(10);
        let other = generate(&network(), &[0x62; 32], 11, &hash_of(11)).unwrap();
        assert_eq!(
            check_position(&network(), &Chain, &founding, &other, 11 * 150),
            Err(MedallionError::KeyMismatch)
        );
    }

    #[test]
    fn continuity_statements_bind_both_keys_and_the_position() {
        let (g, m) = ([0x71; 32], [0x72; 32]);
        let (pk_g, pk_m) = (ed25519_public(&g), ed25519_public(&m));
        let s = continuity_statement(&g, &m, 10);
        assert_eq!(check_continuity(&s, &pk_g, &pk_m, 10), Ok(()));
        // Another position, another continuity key, another Medallion key.
        assert!(check_continuity(&s, &pk_g, &pk_m, 11).is_err());
        assert!(check_continuity(&s, &ed25519_public(&[0x73; 32]), &pk_m, 10).is_err());
        assert!(check_continuity(&s, &pk_g, &ed25519_public(&[0x73; 32]), 10).is_err());
        // Each half alone is not enough: a seller cannot claim someone
        // else's continuity key, and a continuity key cannot claim
        // someone else's position.
        let forged = continuity_statement(&[0x74; 32], &m, 10);
        let mixed = ContinuityStatement {
            by_continuity: forged.by_continuity,
            by_medallion: s.by_medallion,
        };
        assert!(check_continuity(&mixed, &pk_g, &pk_m, 10).is_err());
    }
}
