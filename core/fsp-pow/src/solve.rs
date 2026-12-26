//! Wagner's generalized-birthday algorithm.
//!
//! This is a plain, single-threaded solver. It keeps one table of partial
//! sums and, for each round, a table of the two rows of the previous table
//! that each partial sum was made from. The index lists are rebuilt from
//! those links at the end, so the tables stay the same width however many
//! indices a row stands for. It makes no use of the further memory savings
//! that tuned solvers apply.

use alloc::vec::Vec;

use crate::leaf::{LeafHasher, digit};
use crate::{PERSONALIZATION, Params, Seed, Solution};

/// The widest digit the solver accepts. At 24 bits the first table has
/// `2^25` rows and a run needs a few gigabytes.
pub const MAX_SOLVER_COLLISION_BITS: u32 = 24;

/// The number of rows a table may always grow to, however small the initial
/// list. The size of each table is roughly the square of the one before,
/// scaled, so a chance excess in the first round doubles in proportion every
/// round. With a few hundred rows that excess is often large, and a limit of
/// twice the initial list would discard solutions in many runs.
const SMALL_TABLE_LIMIT: usize = 1 << 16;

/// Sorts the rows of `rows`, each `width` words, into groups that share the
/// `bits`-bit digit at `position`.
///
/// On return `order` holds the row numbers group by group, and the group of
/// digit `d` is `order[starts[d]..starts[d + 1]]`.
fn group(
    rows: &[u64],
    width: usize,
    position: u32,
    bits: u32,
    order: &mut Vec<u32>,
    starts: &mut Vec<u32>,
) {
    // Counts go two places up, so that after the running sum `starts[d + 1]`
    // is where group `d` begins. Placing the rows then advances each of
    // those to where its group ends, which is where the next begins, and
    // leaves the beginning of group `d` in `starts[d]`.
    starts.clear();
    starts.resize((1usize << bits) + 2, 0);
    for row in rows.chunks(width) {
        starts[digit(row, position, bits) as usize + 2] += 1;
    }
    for value in 1..starts.len() {
        starts[value] += starts[value - 1];
    }
    order.clear();
    order.resize(rows.len() / width, 0);
    for (number, row) in rows.chunks(width).enumerate() {
        let slot = &mut starts[digit(row, position, bits) as usize + 1];
        order[*slot as usize] = number as u32;
        *slot += 1;
    }
}

/// Calls `visit` with every pair of rows in the same group, until it returns
/// `false`.
fn for_each_pair(order: &[u32], starts: &[u32], mut visit: impl FnMut(u32, u32) -> bool) {
    for bounds in starts.windows(2) {
        let group = &order[bounds[0] as usize..bounds[1] as usize];
        for (place, &a) in group.iter().enumerate() {
            for &b in &group[place + 1..] {
                if !visit(a, b) {
                    return;
                }
            }
        }
    }
}

/// Appends the indices under row `row` of table `level` to `out`, arranged
/// to satisfy the ordering constraint. Table 0 is the initial list, in which
/// a row's number is its index.
fn expand(links: &[Vec<[u32; 2]>], level: usize, row: u32, out: &mut Vec<u32>) {
    if level == 0 {
        out.push(row);
        return;
    }
    let [a, b] = links[level - 1][row as usize];
    let start = out.len();
    expand(links, level - 1, a, out);
    let middle = out.len();
    expand(links, level - 1, b, out);
    if out[start] > out[middle] {
        out[start..].rotate_left(middle - start);
    }
}

/// An Equihash solver and its tables.
///
/// The tables are allocated on first use and kept, so a solver that is used
/// again does not allocate again. Their size depends on the parameters and
/// hardly at all on the seed: see `docs/trials/equihash.md` for measured
/// figures. Dropping the solver frees them.
#[derive(Debug)]
pub struct Solver {
    params: Params,
    /// The current table: partial sums, each `Params::words` of the bits
    /// that remain.
    rows: Vec<u64>,
    /// The table being built.
    next_rows: Vec<u64>,
    /// For each round but the last, the two rows of the previous table that
    /// each row of the next was made from.
    links: Vec<Vec<[u32; 2]>>,
    /// Scratch space for [`group`].
    order: Vec<u32>,
    /// Scratch space for [`group`].
    starts: Vec<u32>,
}

impl Solver {
    /// Returns a solver for `params`, or `None` if a digit at `params` is
    /// wider than [`MAX_SOLVER_COLLISION_BITS`]. Nothing is allocated until
    /// the solver is used.
    pub fn new(params: Params) -> Option<Self> {
        if params.collision_bits() > MAX_SOLVER_COLLISION_BITS {
            return None;
        }
        let mut links = Vec::new();
        links.resize_with(params.k() as usize - 1, Vec::new);
        Some(Self {
            params,
            rows: Vec::new(),
            next_rows: Vec::new(),
            links,
            order: Vec::new(),
            starts: Vec::new(),
        })
    }

    /// The parameters this solver was made for.
    pub const fn params(&self) -> Params {
        self.params
    }

    /// Returns every solution the solver finds for `seed` with `nonce`, in
    /// increasing order of their indices. The list is often empty.
    pub fn solve_with_nonce(&mut self, seed: &Seed, nonce: u32) -> Vec<Solution> {
        let hasher = LeafHasher::new(
            self.params,
            PERSONALIZATION,
            &[seed.as_bytes(), &nonce.to_le_bytes()],
        );
        self.solve_indices(&hasher)
            .into_iter()
            .map(|indices| Solution { nonce, indices })
            .collect()
    }

    /// Finds a solution for `seed`.
    ///
    /// Nonces are tried from zero upward, and the result is the first
    /// solution of the first nonce that has one, so it is the same on every
    /// run. Returns `None` only if no nonce has a solution.
    pub fn solve(&mut self, seed: &Seed) -> Option<Solution> {
        (0..=u32::MAX).find_map(|nonce| self.solve_with_nonce(seed, nonce).into_iter().next())
    }

    /// Returns every solution the algorithm finds for the puzzle `hasher`
    /// defines, each as `2^k` indices in the required order, sorted and
    /// without repeats.
    ///
    /// Each table is limited to twice the size of the initial list, or to
    /// [`SMALL_TABLE_LIMIT`] rows if that is more. The expected size is that
    /// of the initial list, so the limit is rarely reached. When it is, some
    /// solutions are missed.
    pub(crate) fn solve_indices(&mut self, hasher: &LeafHasher) -> Vec<Vec<u32>> {
        let params = self.params;
        let Self {
            rows,
            next_rows,
            links,
            order,
            starts,
            ..
        } = self;
        let bits = params.collision_bits();
        let rounds = params.k() as usize;
        let leaves = params.leaf_count() as usize;
        let limit = (2 * leaves).max(SMALL_TABLE_LIMIT);
        // Tables are close to the size of the initial list. Reserving a
        // little more than that avoids growing them a piece at a time.
        let expected = leaves + leaves / 8;

        let mut remaining = params.n();
        let mut width = Params::words(remaining);
        hasher.leaves(leaves, rows);

        // Every round but the last: pair rows that agree on the leading
        // digit, and keep the exclusive or of each pair with that digit
        // removed.
        for made in links.iter_mut() {
            let next_remaining = remaining - bits;
            let next_width = Params::words(next_remaining);
            group(rows, width, next_remaining, bits, order, starts);
            next_rows.clear();
            next_rows.reserve(expected * next_width);
            made.clear();
            made.reserve(expected);
            for_each_pair(order, starts, |a, b| {
                let left = &rows[a as usize * width..][..next_width];
                let right = &rows[b as usize * width..][..next_width];
                let start = next_rows.len();
                next_rows.extend(left.iter().zip(right).map(|(x, y)| x ^ y));
                if next_rows[start..].iter().all(|&word| word == 0) {
                    // The two rows are equal in every remaining digit. Such
                    // a pair almost always stands for the same indices
                    // twice, and keeping it would multiply through the
                    // later rounds.
                    next_rows.truncate(start);
                } else {
                    made.push([a, b]);
                }
                made.len() < limit
            });
            core::mem::swap(rows, next_rows);
            remaining = next_remaining;
            width = next_width;
        }

        // The last round: two digits remain, and both must agree.
        group(rows, width, remaining - bits, bits, order, starts);
        let mut found: Vec<[u32; 2]> = Vec::new();
        for_each_pair(order, starts, |a, b| {
            if rows[a as usize * width..][..width] == rows[b as usize * width..][..width] {
                found.push([a, b]);
            }
            found.len() < leaves
        });

        let mut solutions = Vec::new();
        for [a, b] in found {
            let mut indices = Vec::with_capacity(params.solution_indices());
            expand(links, rounds - 1, a, &mut indices);
            let middle = indices.len();
            expand(links, rounds - 1, b, &mut indices);
            if indices[0] > indices[middle] {
                indices.rotate_left(middle);
            }
            let mut sorted = indices.clone();
            sorted.sort_unstable();
            if sorted.windows(2).all(|pair| pair[0] != pair[1]) {
                solutions.push(indices);
            }
        }
        solutions.sort_unstable();
        solutions.dedup();
        solutions
    }
}
