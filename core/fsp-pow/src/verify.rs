//! Checking a list of indices against the Equihash conditions.

use alloc::vec::Vec;

use crate::leaf::{LeafHasher, digit};
use crate::{Params, PowError};

/// Checks that `indices` solve the puzzle `hasher` defines.
///
/// The indices are the leaves of a binary tree of height `k`, in order. The
/// conditions, from the Equihash paper as Zcash applies them, are:
///
/// - there are `2^k` indices, each below `2^index_bits`, all different;
/// - at every node, the first index of the left subtree is smaller than the
///   first index of the right subtree (the ordering constraint, which leaves
///   one valid arrangement of any set of indices);
/// - at every node of height `h`, the exclusive or of the hash values below
///   it is zero in its first `h` digits (the binding of the solution to
///   Wagner's algorithm);
/// - the exclusive or of all the hash values is zero.
pub(crate) fn check_indices(
    params: Params,
    hasher: &LeafHasher,
    indices: &[u32],
) -> Result<(), PowError> {
    if indices.len() != params.solution_indices() {
        return Err(PowError::IndexCount);
    }
    if indices
        .iter()
        .any(|&index| u64::from(index) >= params.leaf_count())
    {
        return Err(PowError::IndexOutOfRange);
    }
    let mut sorted = indices.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(PowError::DuplicateIndex);
    }

    let width = hasher.width();
    let mut rows: Vec<u64> = alloc::vec![0u64; indices.len() * width];
    for (&index, row) in indices.iter().zip(rows.chunks_mut(width)) {
        hasher.leaf(index, row);
    }

    // Combine level by level. After the pass for height `h`, the row at each
    // multiple of `2^h` holds the exclusive or of the `2^h` leaves from there.
    let bits = params.collision_bits();
    for height in 1..=params.k() {
        let half = 1usize << (height - 1);
        for start in (0..indices.len()).step_by(2 * half) {
            if indices[start] >= indices[start + half] {
                return Err(PowError::OutOfOrder);
            }
            let (left, right) = rows[start * width..].split_at_mut(half * width);
            let (left, right) = (&mut left[..width], &right[..width]);
            for (a, b) in left.iter_mut().zip(right) {
                *a ^= *b;
            }
            if digit(left, params.n() - height * bits, bits) != 0 {
                return Err(PowError::NoCollision);
            }
        }
    }
    if rows[..width].iter().any(|&word| word != 0) {
        return Err(PowError::NonZeroSum);
    }
    Ok(())
}
