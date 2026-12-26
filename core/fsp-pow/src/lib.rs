//! Medallion proof-of-work (whitepaper Section 6 and Appendix C).
//!
//! A Medallion carries an Equihash solution over a seed that binds a Solana
//! block hash to an Ed25519 key. This crate computes the seed, finds
//! solutions, checks them, and packs them into bytes. It does not check the
//! signature or the block hash; that belongs to the `medallion` module of
//! `fsp-proto`.
//!
//! The crate does no input or output and builds without the standard
//! library, given an allocator. Solving is a plain function call that runs
//! to completion on the calling thread; a [`Solver`] keeps its tables
//! between calls. The worker pool that bounds cores and memory (server build
//! plan, WP 2.1) is not written yet.
//!
//! # What is provisional
//!
//! The whitepaper leaves three things open, and this crate fills them in so
//! that code can be written. Each is recorded in `docs/trials/equihash.md`
//! and may change when the whitepaper settles it.
//!
//! - **The hash inside Equihash.** [`PERSONALIZATION`] and the construction
//!   described there.
//! - **A nonce.** Many seeds have no solution, and Appendix C gives no way
//!   to try again under the same key and block hash. The hash input here is
//!   the seed followed by a four-byte nonce, and the nonce is part of a
//!   [`Solution`].
//! - **The encoding of a solution** (Appendix G.11): [`Solution::encode`].

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod encoding;
mod error;
mod leaf;
mod params;
mod solve;
mod verify;

#[cfg(test)]
mod zcash_vectors;

use alloc::vec::Vec;

use fsp_wire::hash::{Sha2, Sha256};

pub use encoding::{pack_indices, unpack_indices};
pub use error::PowError;
pub use params::Params;
pub use solve::{MAX_SOLVER_COLLISION_BITS, Solver};

use leaf::LeafHasher;

/// The first eight bytes of the BLAKE2b personalization of the hash inside
/// Equihash. The other eight are `n` and `k` as little-endian `u32`.
///
/// The construction is that of Zcash, which uses `ZcashPoW` here, so the two
/// never produce the same hash values.
pub const PERSONALIZATION: &[u8; 8] = b"FSP1/pow";

/// The length in bytes of the nonce in an encoded [`Solution`].
pub const NONCE_LEN: usize = 4;

/// The input to the proof-of-work: `seed` of Appendix C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Seed(pub [u8; 32]);

impl Seed {
    /// The seed as bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Computes the seed of Algorithm 1 in Appendix C:
/// `SHA-256(block_hash || public_key || signature)`.
///
/// `signature` is the Ed25519 signature of `block_hash` under the secret key
/// of `public_key`. This function does not check it.
pub fn seed(block_hash: &[u8; 32], public_key: &[u8; 32], signature: &[u8; 64]) -> Seed {
    Seed(Sha2::hashv(&[block_hash, public_key, signature]))
}

/// An Equihash solution for a seed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Solution {
    /// The value appended to the seed to form the hash input.
    pub nonce: u32,
    /// The `2^k` indices, in the order the ordering constraint fixes.
    pub indices: Vec<u32>,
}

impl Solution {
    /// Encodes the solution in [`Params::solution_len`] bytes: the nonce as
    /// a little-endian `u32`, then the indices as [`pack_indices`] writes
    /// them.
    ///
    /// Fails if there are not `2^k` indices or one is out of range. It does
    /// not check that the solution is valid.
    pub fn encode(&self, params: Params) -> Result<Vec<u8>, PowError> {
        let packed = pack_indices(params, &self.indices)?;
        let mut out = Vec::with_capacity(NONCE_LEN + packed.len());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&packed);
        Ok(out)
    }

    /// Decodes what [`encode`](Self::encode) wrote.
    ///
    /// Fails if `bytes` is not exactly [`Params::solution_len`] long or if a
    /// padding bit is set. A solution has exactly one encoding. Decoding does
    /// not check that the solution is valid.
    pub fn decode(params: Params, bytes: &[u8]) -> Result<Self, PowError> {
        if bytes.len() != params.solution_len() {
            return Err(PowError::WrongLength);
        }
        let (nonce, packed) = bytes.split_at(NONCE_LEN);
        let nonce = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        let indices = unpack_indices(params, packed)?;
        Ok(Self { nonce, indices })
    }
}

/// Returns every solution the solver finds for `seed` with `nonce`, in
/// increasing order of their indices. The list is often empty.
///
/// Returns nothing if a digit at `params` is wider than
/// [`MAX_SOLVER_COLLISION_BITS`].
///
/// This makes a [`Solver`], uses it once, and drops it. To solve more than
/// once, keep a [`Solver`].
pub fn solve_with_nonce(params: Params, seed: &Seed, nonce: u32) -> Vec<Solution> {
    Solver::new(params)
        .map(|mut solver| solver.solve_with_nonce(seed, nonce))
        .unwrap_or_default()
}

/// Finds a solution for `seed`.
///
/// Nonces are tried from zero upward, and the result is the first solution
/// of the first nonce that has one, so it is the same on every run. How
/// often a nonce has no solution depends on the parameters:
/// `docs/trials/equihash.md` has measured rates.
///
/// Returns `None` if a digit at `params` is wider than
/// [`MAX_SOLVER_COLLISION_BITS`], or if no nonce has a solution.
pub fn solve(params: Params, seed: &Seed) -> Option<Solution> {
    Solver::new(params)?.solve(seed)
}

/// Checks `solution` against `seed`, and says what is wrong if it fails.
///
/// The conditions are those of the Equihash paper: `2^k` different indices
/// in range, the ordering constraint at every node of the tree, a collision
/// on the right digit at every level, and a sum of zero.
pub fn check(params: Params, seed: &Seed, solution: &Solution) -> Result<(), PowError> {
    let hasher = LeafHasher::new(
        params,
        PERSONALIZATION,
        &[seed.as_bytes(), &solution.nonce.to_le_bytes()],
    );
    verify::check_indices(params, &hasher, &solution.indices)
}

/// Returns whether `solution` is a valid solution for `seed`.
pub fn verify(params: Params, seed: &Seed, solution: &Solution) -> bool {
    check(params, seed, solution).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parameters chosen for tests in `docs/trials/equihash.md`.
    const TEST: Params = Params::new(48, 5).unwrap();

    /// A seed made from the three inputs filled with bytes derived from
    /// `number`.
    fn test_seed(number: u8) -> Seed {
        seed(
            &[number; 32],
            &[number.wrapping_add(1); 32],
            &[number.wrapping_add(2); 64],
        )
    }

    /// A fixed sequence of pseudo-random numbers.
    struct Sequence(u64);

    impl Sequence {
        fn next(&mut self) -> u64 {
            // SplitMix64.
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn seed_is_the_hash_of_the_three_fields_in_order() {
        let block_hash = [0x11u8; 32];
        let public_key = [0x22u8; 32];
        let signature = [0x33u8; 64];
        let mut joined = Vec::new();
        joined.extend_from_slice(&block_hash);
        joined.extend_from_slice(&public_key);
        joined.extend_from_slice(&signature);
        assert_eq!(
            seed(&block_hash, &public_key, &signature).0,
            Sha2::hashv(&[&joined])
        );
        // Computed with Python's hashlib over the same 128 bytes.
        let expected = [
            0x43, 0x1d, 0x6f, 0xea, 0x3f, 0x54, 0xd2, 0xae, 0xf7, 0x1d, 0x3f, 0x4a, 0x0e, 0xbe,
            0x3f, 0xee, 0xce, 0x82, 0x05, 0x68, 0xc9, 0xd9, 0x4b, 0xdd, 0x8e, 0x40, 0xcd, 0xd2,
            0x6d, 0x6c, 0xd0, 0xfa,
        ];
        assert_eq!(seed(&block_hash, &public_key, &signature).0, expected);
        assert_ne!(
            seed(&public_key, &block_hash, &signature),
            seed(&block_hash, &public_key, &signature)
        );
    }

    #[test]
    fn solutions_verify_for_many_seeds() {
        let mut retried = 0;
        for number in 0..40 {
            let seed = test_seed(number);
            let solution = solve(TEST, &seed).expect("a nonce with a solution");
            retried += u32::from(solution.nonce != 0);
            assert_eq!(check(TEST, &seed, &solution), Ok(()));
            assert!(verify(TEST, &seed, &solution));
            // The solution belongs to this seed and this nonce only.
            assert!(!verify(TEST, &test_seed(number + 100), &solution));
            let mut other = solution.clone();
            other.nonce += 1;
            assert!(!verify(TEST, &seed, &other));
            // Solving again gives the same answer.
            assert_eq!(solve(TEST, &seed), Some(solution));
        }
        // Some seeds have no solution at nonce zero. If none of forty did,
        // the nonce would be untested.
        assert!(retried > 0);
    }

    #[test]
    fn every_solution_of_a_nonce_verifies() {
        let mut total = 0;
        for number in 0..20 {
            let seed = test_seed(number);
            for nonce in 0..5 {
                let solutions = solve_with_nonce(TEST, &seed, nonce);
                assert!(solutions.windows(2).all(|pair| pair[0] != pair[1]));
                for solution in &solutions {
                    assert_eq!(check(TEST, &seed, solution), Ok(()));
                }
                total += solutions.len();
            }
        }
        // Enough runs that some have several solutions and some have none.
        assert!((20..400).contains(&total), "{total} solutions in 100 runs");
    }

    #[test]
    fn a_reused_solver_gives_the_same_answers() {
        let mut solver = Solver::new(TEST).unwrap();
        assert_eq!(solver.params(), TEST);
        for number in 0..20 {
            let seed = test_seed(number);
            for nonce in 0..3 {
                assert_eq!(
                    solver.solve_with_nonce(&seed, nonce),
                    solve_with_nonce(TEST, &seed, nonce)
                );
            }
            assert_eq!(solver.solve(&seed), solve(TEST, &seed));
        }
    }

    #[test]
    fn solutions_verify_at_other_parameters() {
        for (n, k) in [
            (48, 5),
            (72, 5),
            (96, 5),
            (64, 3),
            (48, 2),
            (32, 1),
            (80, 4),
        ] {
            let params = Params::new(n, k).unwrap();
            let seed = test_seed(n as u8);
            let solution = solve(params, &seed).expect("a nonce with a solution");
            assert_eq!(check(params, &seed, &solution), Ok(()), "({n}, {k})");
            let bytes = solution.encode(params).unwrap();
            assert_eq!(bytes.len(), params.solution_len());
            assert_eq!(Solution::decode(params, &bytes), Ok(solution));
        }
    }

    #[test]
    fn solver_refuses_digits_it_cannot_hold() {
        let params = Params::new(200, 7).unwrap();
        assert_eq!(params.collision_bits(), 25);
        assert_eq!(solve(params, &test_seed(0)), None);
        assert!(solve_with_nonce(params, &test_seed(0), 0).is_empty());
        assert!(Solver::new(params).is_none());
    }

    #[test]
    fn changed_index_is_rejected() {
        let seed = test_seed(1);
        let solution = solve(TEST, &seed).unwrap();
        for place in 0..solution.indices.len() {
            for change in [1u32, 2, 0x100] {
                let mut bad = solution.clone();
                bad.indices[place] ^= change;
                assert!(!verify(TEST, &seed, &bad), "index {place} xor {change}");
            }
        }
        // A changed leaf breaks the collision at the lowest level, unless
        // it happens to repeat another index.
        let mut bad = solution.clone();
        bad.indices[5] ^= 1;
        assert!(matches!(
            check(TEST, &seed, &bad),
            Err(PowError::NoCollision | PowError::DuplicateIndex | PowError::OutOfOrder)
        ));
    }

    #[test]
    fn broken_order_is_rejected() {
        let seed = test_seed(2);
        let solution = solve(TEST, &seed).unwrap();
        // Swap the two halves of the subtree of each size at each place.
        // The hash values still sum to zero, so only the order is wrong.
        for half in [1usize, 2, 4, 8, 16] {
            for start in (0..32).step_by(2 * half) {
                let mut bad = solution.clone();
                bad.indices[start..start + 2 * half].rotate_left(half);
                assert_eq!(
                    check(TEST, &seed, &bad),
                    Err(PowError::OutOfOrder),
                    "halves of {half} at {start}"
                );
            }
        }
        // Sorting the indices breaks the tree itself.
        let mut bad = solution.clone();
        bad.indices.sort_unstable();
        assert_ne!(bad, solution);
        assert!(!verify(TEST, &seed, &bad));
    }

    #[test]
    fn duplicate_index_is_rejected() {
        let seed = test_seed(3);
        let solution = solve(TEST, &seed).unwrap();
        // One index copied over another.
        let mut bad = solution.clone();
        bad.indices[9] = bad.indices[8];
        assert_eq!(check(TEST, &seed, &bad), Err(PowError::DuplicateIndex));
        // Each index twice: every pair sums to zero, so the sum is zero.
        let mut bad = solution.clone();
        for place in 0..16 {
            bad.indices[2 * place] = solution.indices[place];
            bad.indices[2 * place + 1] = solution.indices[place];
        }
        assert_eq!(check(TEST, &seed, &bad), Err(PowError::DuplicateIndex));
        // The first half twice.
        let mut bad = solution.clone();
        bad.indices.copy_within(0..16, 16);
        assert_eq!(check(TEST, &seed, &bad), Err(PowError::DuplicateIndex));
        // All zeros also sums to zero.
        let bad = Solution {
            nonce: 0,
            indices: alloc::vec![0; 32],
        };
        assert_eq!(check(TEST, &seed, &bad), Err(PowError::DuplicateIndex));
    }

    #[test]
    fn wrong_count_and_range_are_rejected() {
        let seed = test_seed(4);
        let solution = solve(TEST, &seed).unwrap();
        let mut bad = solution.clone();
        bad.indices.pop();
        assert_eq!(check(TEST, &seed, &bad), Err(PowError::IndexCount));
        let mut bad = solution.clone();
        bad.indices.push(0);
        assert_eq!(check(TEST, &seed, &bad), Err(PowError::IndexCount));
        let mut bad = solution.clone();
        bad.indices.clear();
        assert_eq!(check(TEST, &seed, &bad), Err(PowError::IndexCount));
        // Bits above the index width are not ignored.
        let mut bad = solution.clone();
        bad.indices[0] |= 1 << 9;
        assert_eq!(check(TEST, &seed, &bad), Err(PowError::IndexOutOfRange));
        // A solution for other parameters.
        let other = Params::new(72, 5).unwrap();
        assert!(!verify(other, &seed, &solution));
    }

    #[test]
    fn encoding_round_trips() {
        for number in 0..20 {
            let seed = test_seed(number);
            let solution = solve(TEST, &seed).unwrap();
            let bytes = solution.encode(TEST).unwrap();
            assert_eq!(bytes.len(), 40);
            assert_eq!(bytes[..4], solution.nonce.to_le_bytes());
            let decoded = Solution::decode(TEST, &bytes).unwrap();
            assert_eq!(decoded, solution);
            assert!(verify(TEST, &seed, &decoded));
        }
    }

    #[test]
    fn decoding_rejects_wrong_lengths() {
        for length in (0..120).filter(|&length| length != 40) {
            assert_eq!(
                Solution::decode(TEST, &alloc::vec![0u8; length]),
                Err(PowError::WrongLength)
            );
        }
    }

    #[test]
    fn decoding_arbitrary_bytes_does_not_panic() {
        let sets = [
            (48, 5),
            (96, 5),
            (200, 9),
            (24, 1),
            (72, 2),
            (40, 4),
            (248, 7),
        ];
        let mut sequence = Sequence(7);
        let seed = test_seed(5);
        let mut decoded = 0;
        for round in 0..20_000 {
            let (n, k) = sets[round % sets.len()];
            let params = Params::new(n, k).unwrap();
            // Mostly the right length, sometimes near it, sometimes anything.
            let length = match sequence.next() % 8 {
                0 => (sequence.next() % 2048) as usize,
                1 => params.solution_len() + 1,
                2 => params.solution_len() - 1,
                _ => params.solution_len(),
            };
            let mut bytes: Vec<u8> = (0..length).map(|_| sequence.next() as u8).collect();
            if sequence.next().is_multiple_of(2) && length > 0 {
                // Clear the last byte so that padding is often valid.
                bytes[length - 1] = 0;
            }
            match Solution::decode(params, &bytes) {
                Ok(solution) => {
                    decoded += 1;
                    assert_eq!(solution.indices.len(), params.solution_indices());
                    // Decoding and encoding are inverses.
                    assert_eq!(solution.encode(params).unwrap(), bytes);
                    // Random indices are not a solution, and checking them
                    // does not panic either.
                    assert!(!verify(params, &seed, &solution));
                }
                Err(error) => assert!(matches!(
                    error,
                    PowError::WrongLength | PowError::NonZeroPadding
                )),
            }
        }
        assert!(decoded > 5_000, "only {decoded} inputs decoded");
    }
}
