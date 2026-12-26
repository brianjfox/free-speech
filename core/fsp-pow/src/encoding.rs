//! The compact encoding of a solution's indices.
//!
//! Each index is written in [`Params::index_bits`] bits, most significant
//! bit first, and the indices are concatenated with no gaps. If the total is
//! not a whole number of bytes, the last byte is filled with zero bits. This
//! is the "minimal" encoding Zcash uses. At Zcash's parameters the total is
//! always a whole number of bytes, so the padding rule is an addition here.

use alloc::vec::Vec;

use crate::{Params, PowError};

/// Packs `indices` for `params`.
///
/// Fails if there are not `2^k` indices or if one does not fit in the index
/// width.
pub fn pack_indices(params: Params, indices: &[u32]) -> Result<Vec<u8>, PowError> {
    if indices.len() != params.solution_indices() {
        return Err(PowError::IndexCount);
    }
    let bits = params.index_bits();
    let mut out = Vec::with_capacity(params.packed_indices_len());
    let mut acc: u64 = 0;
    let mut held: u32 = 0;
    for &index in indices {
        if u64::from(index) >> bits != 0 {
            return Err(PowError::IndexOutOfRange);
        }
        acc = (acc << bits) | u64::from(index);
        held += bits;
        while held >= 8 {
            held -= 8;
            out.push((acc >> held) as u8);
        }
    }
    if held > 0 {
        out.push((acc << (8 - held)) as u8);
    }
    Ok(out)
}

/// Unpacks the indices of a solution for `params`.
///
/// Fails if `bytes` is not exactly [`Params::packed_indices_len`] long or if
/// a padding bit is set. Every index returned fits in the index width.
pub fn unpack_indices(params: Params, bytes: &[u8]) -> Result<Vec<u32>, PowError> {
    if bytes.len() != params.packed_indices_len() {
        return Err(PowError::WrongLength);
    }
    let bits = params.index_bits();
    let mask = (1u64 << bits) - 1;
    let mut out = Vec::with_capacity(params.solution_indices());
    let mut acc: u64 = 0;
    let mut held: u32 = 0;
    for &byte in bytes {
        acc = (acc << 8) | u64::from(byte);
        held += 8;
        while held >= bits && out.len() < params.solution_indices() {
            held -= bits;
            out.push(((acc >> held) & mask) as u32);
        }
    }
    // What remains is padding: fewer than eight bits, all in the last byte.
    if acc & ((1u64 << held) - 1) != 0 {
        return Err(PowError::NonZeroPadding);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The index-packing examples from the tests of the Zcash `equihash`
    /// crate, at (80, 3): eight indices of 21 bits.
    #[test]
    fn matches_the_zcash_examples() {
        let params = Params::new(80, 3).unwrap();
        let cases: [(&[u8], [u32; 8]); 4] = [
            (
                &[
                    0x00, 0x00, 0x08, 0x00, 0x00, 0x40, 0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00,
                    0x80, 0x00, 0x04, 0x00, 0x00, 0x20, 0x00, 0x01,
                ],
                [1; 8],
            ),
            (&[0xff; 21], [2097151; 8]),
            (
                &[
                    0x0f, 0xff, 0xf8, 0x00, 0x20, 0x03, 0xff, 0xfe, 0x00, 0x08, 0x00, 0xff, 0xff,
                    0x80, 0x02, 0x00, 0x3f, 0xff, 0xe0, 0x00, 0x80,
                ],
                [131071, 128, 131071, 128, 131071, 128, 131071, 128],
            ),
            (
                &[
                    0x00, 0x02, 0x20, 0x00, 0x0a, 0x7f, 0xff, 0xfe, 0x00, 0x4d, 0x10, 0x01, 0x4c,
                    0x80, 0x0f, 0xfc, 0x00, 0x00, 0x2f, 0xff, 0xff,
                ],
                [68, 41, 2097151, 1233, 665, 1023, 1, 1048575],
            ),
        ];
        for (packed, indices) in cases {
            assert_eq!(pack_indices(params, &indices).unwrap(), packed);
            assert_eq!(unpack_indices(params, packed).unwrap(), indices);
        }
    }

    #[test]
    fn padding_is_written_as_zero_and_checked() {
        // Two indices of 13 bits: 26 bits and 6 bits of padding.
        let params = Params::new(24, 1).unwrap();
        let packed = pack_indices(params, &[0x1fff, 0x1001]).unwrap();
        assert_eq!(packed, [0xff, 0xfc, 0x00, 0x40]);
        assert_eq!(unpack_indices(params, &packed).unwrap(), [0x1fff, 0x1001]);
        for bit in 0..6 {
            let mut bad = packed.clone();
            bad[3] |= 1 << bit;
            assert_eq!(
                unpack_indices(params, &bad),
                Err(PowError::NonZeroPadding),
                "padding bit {bit}"
            );
        }
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        let params = Params::new(48, 5).unwrap();
        let len = params.packed_indices_len();
        for bad in [0, 1, len - 1, len + 1, 2 * len] {
            assert_eq!(
                unpack_indices(params, &alloc::vec![0u8; bad]),
                Err(PowError::WrongLength)
            );
        }
        assert!(unpack_indices(params, &alloc::vec![0u8; len]).is_ok());
    }

    #[test]
    fn packing_checks_count_and_range() {
        let params = Params::new(48, 5).unwrap();
        assert_eq!(pack_indices(params, &[0; 31]), Err(PowError::IndexCount));
        assert_eq!(pack_indices(params, &[0; 33]), Err(PowError::IndexCount));
        let mut indices = [0u32; 32];
        indices[7] = 512;
        assert_eq!(
            pack_indices(params, &indices),
            Err(PowError::IndexOutOfRange)
        );
        indices[7] = 511;
        assert!(pack_indices(params, &indices).is_ok());
    }

    #[test]
    fn every_supported_width_round_trips() {
        // One parameter set for each digit width from 1 to 31 bits.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for digit in 1..=31u32 {
            let Some(params) = [1u32, 2, 3, 5, 7, 15]
                .into_iter()
                .find_map(|k| Params::new(digit * (k + 1), k))
            else {
                panic!("no parameters with a digit of {digit} bits");
            };
            let mask = (params.leaf_count() - 1) as u32;
            let indices: Vec<u32> = (0..params.solution_indices())
                .map(|_| {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (state >> 32) as u32 & mask
                })
                .collect();
            let packed = pack_indices(params, &indices).unwrap();
            assert_eq!(packed.len(), params.packed_indices_len());
            assert_eq!(unpack_indices(params, &packed).unwrap(), indices);
        }
    }
}
