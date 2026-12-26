//! The hash inside Equihash, written `H'` in Appendix C of the whitepaper.
//!
//! The construction is the one Zcash uses, with a different personalization
//! string. BLAKE2b is keyed by a 16-byte personalization: eight bytes of
//! text, then `n` and `k` as little-endian `u32`. Its output length is the
//! largest multiple of `n / 8` bytes that fits in 64. The hash input is the
//! caller's input followed by a block number as a little-endian `u32`, and
//! one output is cut into `512 / n` hash values. The hash value of index `i`
//! is therefore piece `i mod (512 / n)` of block `i / (512 / n)`.
//!
//! A hash value is read as a big-endian number of `n` bits. Its first digit
//! is its most significant `n / (k + 1)` bits.

use alloc::vec::Vec;

use blake2b_simd::{Params as Blake2bParams, State};

use crate::Params;

/// Computes hash values for one input.
///
/// Values are returned as little-endian sequences of 64-bit words: word 0
/// holds the least significant 64 bits.
pub(crate) struct LeafHasher {
    base: State,
    params: Params,
}

impl LeafHasher {
    /// Prepares to hash the concatenation of `input` under `personal`.
    pub(crate) fn new(params: Params, personal: &[u8; 8], input: &[&[u8]]) -> Self {
        let mut personalization = [0u8; 16];
        personalization[..8].copy_from_slice(personal);
        personalization[8..12].copy_from_slice(&params.n().to_le_bytes());
        personalization[12..].copy_from_slice(&params.k().to_le_bytes());
        let mut base = Blake2bParams::new()
            .hash_length(Self::value_len(params) * params.leaves_per_hash() as usize)
            .personal(&personalization)
            .to_state();
        for part in input {
            base.update(part);
        }
        Self { base, params }
    }

    /// The length of one hash value in bytes.
    const fn value_len(params: Params) -> usize {
        (params.n() / 8) as usize
    }

    /// The number of words in one hash value.
    pub(crate) const fn width(&self) -> usize {
        Params::words(self.params.n())
    }

    /// Writes piece `piece` of BLAKE2b output `block` to `out`.
    fn store(&self, block: &[u8], piece: usize, out: &mut [u64]) {
        let len = Self::value_len(self.params);
        let bytes = &block[piece * len..(piece + 1) * len];
        out.fill(0);
        for (position, byte) in bytes.iter().rev().enumerate() {
            out[position / 8] |= u64::from(*byte) << (8 * (position % 8));
        }
    }

    /// Writes the hash value of `index` to `out`, which holds
    /// [`width`](Self::width) words.
    pub(crate) fn leaf(&self, index: u32, out: &mut [u64]) {
        let per_hash = self.params.leaves_per_hash();
        let mut state = self.base.clone();
        state.update(&(index / per_hash).to_le_bytes());
        let block = state.finalize();
        self.store(block.as_bytes(), (index % per_hash) as usize, out);
    }

    /// Replaces the contents of `rows` with the hash values of indices
    /// `0..count`, one after another.
    pub(crate) fn leaves(&self, count: usize, rows: &mut Vec<u64>) {
        let width = self.width();
        let per_hash = self.params.leaves_per_hash() as usize;
        rows.clear();
        rows.resize(count * width, 0);
        for (number, group) in rows.chunks_mut(per_hash * width).enumerate() {
            let mut state = self.base.clone();
            // `count` is at most 2^32, so the block number fits.
            state.update(&(number as u32).to_le_bytes());
            let block = state.finalize();
            for (piece, out) in group.chunks_mut(width).enumerate() {
                self.store(block.as_bytes(), piece, out);
            }
        }
    }
}

/// Returns the `bits` bits of `row` that start `position` bits above the
/// least significant bit. `bits` is at most 32.
pub(crate) fn digit(row: &[u64], position: u32, bits: u32) -> u32 {
    let word = (position / 64) as usize;
    let shift = position % 64;
    let mut value = row[word] >> shift;
    if shift + bits > 64 && word + 1 < row.len() {
        value |= row[word + 1] << (64 - shift);
    }
    (value & ((1u64 << bits) - 1)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digit_reads_across_a_word_boundary() {
        let row = [0xf000_0000_0000_0000u64, 0x0000_0000_0000_0abc];
        assert_eq!(digit(&row, 60, 16), 0xabcf);
        assert_eq!(digit(&row, 0, 8), 0);
        assert_eq!(digit(&row, 64, 12), 0xabc);
        assert_eq!(digit(&row, 100, 28), 0);
        assert_eq!(digit(&[u64::MAX], 40, 24), 0xff_ffff);
    }

    #[test]
    fn single_and_bulk_hashing_agree() {
        for (n, k) in [(48, 5), (96, 5), (200, 9), (72, 2)] {
            let params = Params::new(n, k).unwrap();
            let hasher = LeafHasher::new(params, b"FSP1/pow", &[b"some", b" input"]);
            let width = hasher.width();
            let mut rows = Vec::new();
            hasher.leaves(101, &mut rows);
            let mut one = alloc::vec![0u64; width];
            for index in 0..101usize {
                hasher.leaf(index as u32, &mut one);
                assert_eq!(one, rows[index * width..(index + 1) * width]);
            }
        }
    }

    #[test]
    fn value_is_the_big_endian_reading_of_the_hash_bytes() {
        // Index 11 at n = 96 is piece 1 of block 2 (five values per block).
        let params = Params::new(96, 5).unwrap();
        let hasher = LeafHasher::new(params, b"FSP1/pow", &[b"input"]);
        let mut personal = *b"FSP1/pow\0\0\0\0\0\0\0\0";
        personal[8..12].copy_from_slice(&96u32.to_le_bytes());
        personal[12..].copy_from_slice(&5u32.to_le_bytes());
        let block = Blake2bParams::new()
            .hash_length(60)
            .personal(&personal)
            .to_state()
            .update(b"input")
            .update(&2u32.to_le_bytes())
            .finalize();
        let bytes = &block.as_bytes()[12..24];
        let mut expected = 0u128;
        for byte in bytes {
            expected = (expected << 8) | u128::from(*byte);
        }
        let mut row = [0u64; 2];
        hasher.leaf(11, &mut row);
        assert_eq!(u128::from(row[0]) | (u128::from(row[1]) << 64), expected);
        // The first digit is the first 16 bits of those bytes.
        assert_eq!(
            digit(&row, 80, 16),
            u32::from(u16::from_be_bytes([bytes[0], bytes[1]]))
        );
    }
}
