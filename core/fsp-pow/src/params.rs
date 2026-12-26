//! Equihash parameters and the sizes that follow from them.

/// The largest `n` supported: one BLAKE2b output.
const MAX_N: u32 = 512;

/// The largest `k` supported. A solution has `2^k` indices.
const MAX_K: u32 = 16;

/// The largest number of bits per digit supported. An index has one more bit
/// than a digit and must fit in a `u32`.
const MAX_COLLISION_BITS: u32 = 31;

/// Equihash parameters `(n, k)`, in the notation of the Equihash paper.
///
/// Each hash value has `n` bits, divided into `k + 1` digits of `n / (k + 1)`
/// bits. A solution is `2^k` indices whose hash values sum to zero under
/// exclusive or.
///
/// The network's values are data (ARCHITECTURE.md, rule 10) and are not
/// defined in this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Params {
    n: u32,
    k: u32,
}

impl Params {
    /// Returns the parameters, or `None` if this crate does not support them.
    ///
    /// The requirements are:
    ///
    /// - `n` is a multiple of 8 and at most 512, so that a hash value is a
    ///   whole number of bytes of one BLAKE2b output;
    /// - `k` is between 1 and 16;
    /// - `n` is a multiple of `k + 1`;
    /// - a digit, `n / (k + 1)` bits, is at most 31 bits.
    pub const fn new(n: u32, k: u32) -> Option<Self> {
        if n == 0 || n > MAX_N || !n.is_multiple_of(8) {
            return None;
        }
        if k == 0 || k > MAX_K || !n.is_multiple_of(k + 1) {
            return None;
        }
        if n / (k + 1) > MAX_COLLISION_BITS {
            return None;
        }
        Some(Self { n, k })
    }

    /// The width of a hash value in bits.
    pub const fn n(self) -> u32 {
        self.n
    }

    /// The number of rounds. A solution has `2^k` indices.
    pub const fn k(self) -> u32 {
        self.k
    }

    /// The width of one digit in bits: `n / (k + 1)`.
    pub const fn collision_bits(self) -> u32 {
        self.n / (self.k + 1)
    }

    /// The width of one index in bits: one more than a digit.
    pub const fn index_bits(self) -> u32 {
        self.collision_bits() + 1
    }

    /// The number of hash values in the initial list: `2^index_bits`.
    pub const fn leaf_count(self) -> u64 {
        1u64 << self.index_bits()
    }

    /// The number of indices in a solution: `2^k`.
    pub const fn solution_indices(self) -> usize {
        1usize << self.k
    }

    /// The length in bytes of the packed indices of a solution.
    pub const fn packed_indices_len(self) -> usize {
        (self.solution_indices() * self.index_bits() as usize).div_ceil(8)
    }

    /// The length in bytes of an encoded [`Solution`](crate::Solution): a
    /// four-byte nonce and the packed indices.
    pub const fn solution_len(self) -> usize {
        crate::NONCE_LEN + self.packed_indices_len()
    }

    /// The number of hash values taken from one BLAKE2b output.
    pub(crate) const fn leaves_per_hash(self) -> u32 {
        MAX_N / self.n
    }

    /// The number of 64-bit words that hold `bits` bits.
    pub(crate) const fn words(bits: u32) -> usize {
        bits.div_ceil(64) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_sizes() {
        let p = Params::new(200, 9).unwrap();
        assert_eq!(p.collision_bits(), 20);
        assert_eq!(p.index_bits(), 21);
        assert_eq!(p.leaf_count(), 1 << 21);
        assert_eq!(p.solution_indices(), 512);
        // The Zcash solution size at these parameters.
        assert_eq!(p.packed_indices_len(), 1344);
        assert_eq!(p.leaves_per_hash(), 2);

        let p = Params::new(48, 5).unwrap();
        assert_eq!(p.index_bits(), 9);
        assert_eq!(p.packed_indices_len(), 36);
        assert_eq!(p.solution_len(), 40);
        assert_eq!(p.leaves_per_hash(), 10);

        // 2 indices of 13 bits: 26 bits, padded to 4 bytes.
        assert_eq!(Params::new(24, 1).unwrap().packed_indices_len(), 4);
    }

    #[test]
    fn unsupported_parameters_are_refused() {
        assert!(Params::new(0, 5).is_none());
        assert!(Params::new(96, 0).is_none());
        // Not a multiple of 8.
        assert!(Params::new(60, 5).is_none());
        // Not a multiple of k + 1.
        assert!(Params::new(96, 4).is_none());
        // Wider than one BLAKE2b output.
        assert!(Params::new(520, 4).is_none());
        // A digit of 32 bits.
        assert!(Params::new(64, 1).is_none());
        assert!(Params::new(136, 16).is_some());
        assert!(Params::new(144, 17).is_none());
    }
}
