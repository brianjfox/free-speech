# Trial: Equihash for Medallions

| | |
|---|---|
| Work package | Server build plan, WP 0.4 (and the start of WP 2.1) |
| Date | December 24, 2026 |
| Code | `core/fsp-pow` |
| Vectors | `testdata/vectors/equihash_zcash.json`, `testdata/vectors/medallion_pow.json` |

## 1. Question

Can a Medallion's proof-of-work (whitepaper Section 6 and Appendix C) be solved and verified in Rust at parameters of our choosing, what does it cost in time and memory, and which parameters should tests use?

## 2. What Was Tried

**The Zcash `equihash` crate, version 0.3.1.** Read from source. It was not adopted.

- Its verifier accepts any `(n, k)` with `n` a multiple of 8, `k >= 3`, and indices of at most 32 bits. The BLAKE2b personalization is fixed to `ZcashPoW`, and the function that sets it is private, so the crate cannot verify a puzzle under another personalization string.
- Its solver is behind the `solver` feature, which the crate's change log calls experimental. Since 0.3.1 it is Rust and needs no C compiler, but it depends on `libc` and the standard library. The only entry point is `solve_200_9`. The parameters are a constant, so it cannot solve at any other `(n, k)`.
- It has no solver that could produce test Medallions at small parameters.

**A solver and verifier written for this project.** `core/fsp-pow` has a single-threaded Wagner solver, a verifier, and the packing of indices. It contains no `unsafe` code. BLAKE2b comes from the `blake2b_simd` crate, and SHA-256 from `fsp-wire`.

The hash inside Equihash follows the Zcash construction with a different personalization string:

- BLAKE2b with a 16-byte personalization: `FSP1/pow`, then `n` and `k` as little-endian `u32`.
- Output length `floor(512 / n) * n / 8` bytes. One output is cut into `floor(512 / n)` hash values.
- Hash input: `seed || nonce || block`, where `nonce` and `block` are little-endian `u32` and `block` is the index divided by `floor(512 / n)`.
- A hash value is read as a big-endian number. A digit is `n / (k + 1)` bits. An index is one bit wider.

A solution is `2^k` different indices. Verification checks, at every node of the binary tree over the indices, that the first index on the left is smaller than the first index on the right and that the hash values below the node cancel in as many leading digits as the node's height, and checks that all of them sum to zero.

## 3. Measurements

Machine: Apple M4, 10 cores, 24 GB, macOS 27.4. Rust 1.100.1, release profile, one thread. Command: `/usr/bin/time -l target/release/examples/measure N K RUNS`.

A run is one pass of the solver over one seed and nonce. One `Solver` is used for all the runs of a row and keeps its tables between them. Memory is the peak resident set size of the whole process as reported by `time -l`. It is a measurement, not an estimate, and it includes about 2 MB that the program uses before solving anything.

Other builds were running on the machine at the same time (load average between 3 and 5). The mean times are therefore somewhat high and the least time is the better guide. The numbers were not repeated on an idle machine.

| (n, k) | Initial list | Runs | Solve, mean | Solve, least | Peak memory | Verify, mean | Solutions per run | Runs with none | Encoded solution |
|---|---|---|---|---|---|---|---|---|---|
| (48, 5) | 2^9 | 2000 | 0.057 ms | 0.021 ms | 2.7 MB | 3.4 µs | 0.73 | 1136 (57%) | 40 bytes |
| (72, 5) | 2^13 | 1000 | 0.51 ms | 0.47 ms | 3.2 MB | 3.6 µs | 1.86 | 176 (18%) | 56 bytes |
| (96, 5) | 2^17 | 500 | 9.3 ms | 9.1 ms | 12 MB | 3.9 µs | 1.98 | 75 (15%) | 72 bytes |
| (120, 5) | 2^21 | 30 | 323 ms | 230 ms | 149 MB | 4.7 µs | 1.67 | 4 | 88 bytes |
| (200, 9) | 2^21 | 20 | 525 ms | 491 ms | 277 MB | 72 µs | 1.25 | 4 | 1348 bytes |
| (96, 3) | 2^25 | 10 | 4.8 s | 3.9 s | 1.81 GB | 1.0 µs | 2.30 | 1 | 29 bytes |
| (144, 5) | 2^25 | 10 | 8.4 s | 6.6 s | 2.62 GB | 4.2 µs | 1.90 | 2 | 104 bytes |

Verify time is the mean of about 2000 checks, spread over the first solution of every run that had one. The encoded size includes the four-byte nonce of Section 5.

Reading the table:

- Memory and time follow the size of the initial list, `2^(n/(k+1) + 1)`, and so step by large factors. Between (96, 5) and (120, 5) memory rises twelvefold. There is no parameter set between them with `k = 5`, because `n` must be a multiple of both 8 and `k + 1`.
- Verification costs `2^k` hashes and is a few microseconds at `k = 5`.
- At the larger sets a run finds about two solutions and roughly one run in seven finds none, as the Equihash paper predicts. With 30 runs or fewer the rates in the table are rough. At (48, 5) the list is so small that most runs find none.
- A solver that frees its tables after each run used more memory than this over several runs on macOS (1.3 GB after ten runs at (200, 9)), because the system allocator did not return the freed tables at once. The `Solver` type keeps its tables for that reason.

## 4. Test Parameters

**`(n, k) = (48, 5)`** for tests and the simulator.

- One solver run takes about 0.06 ms and under 3 MB. A seed needs 2.3 runs on average to find a solution, so a Medallion costs about 0.13 ms. This is far under the one-second limit of WP 0.4, and leaves room for a simulator that makes hundreds of Medallions per cycle.
- A solution is 32 indices of 9 bits: 36 bytes, 40 with the nonce.
- More than half of all seeds need a nonce above zero, so tests exercise the retry path constantly.
- It is the set Zcash uses for its regression-test network.

It gives no security and is unlike production sets in one respect: runs often find nothing. Where behavior closer to production is wanted at low cost, (96, 5) is the next candidate: 9 ms, 12 MB, and Zcash publishes vectors for it.

This trial does not choose the network's parameters. The table gives what an honest node pays with this solver at each candidate.

Per ARCHITECTURE.md rule 10 the crate defines no parameter constant. The test set has to be written into the parameter file of WP 2.1.

## 5. Specification Gaps

The whitepaper was not changed. These are the points WP 2.1 has to settle (prerequisite P4 covers only the third).

1. **The hash inside Equihash is not specified.** Appendix C names `H'` and no more. The construction in Section 2 is this trial's choice.
2. **There is no nonce.** Appendix C and the Medallion layout of Appendix G.9 have no field that lets a Peddler try again when a seed has no solution, and between 15% and 57% of seeds have none, depending on the parameters. A new key gives a new seed, but that is not available for the current-cycle Medallion of an existing position, whose key is fixed, and standard Ed25519 signing gives one signature per key and message. This crate appends a `u32` nonce to the seed in the hash input and carries it with the solution. The whitepaper needs a nonce in Appendix C and in the Medallion encoding, or another rule.
3. **The compact encoding (Appendix G.11, prerequisite P4).** Proposed and implemented: the nonce as a little-endian `u32`, then the `2^k` indices in `n/(k+1) + 1` bits each, most significant bit first, with zero bits filling the last byte. The indices are packed as Zcash packs them. The length is fixed by the parameters, so the length field of Appendix G.9 carries no information. Decoders reject any other length and any nonzero padding bit, so a solution has one encoding.
4. **The seed has no tag.** Appendix G.1 says every hash with a distinct purpose begins with a tag, and `fsp-wire` defines `FSP1/medallion` for "Medallion seed and address". Appendix C defines the seed as `h(e_c || pk || sig)` with no tag. `fsp_pow::seed` follows Appendix C. One of the two has to change.
5. **A seed has several solutions.** A run finds about two, and each nonce gives more. The address is the hash of the encoded founding Medallion, which includes the solution, so a Peddler can pick among several addresses per run and more at one run each. A new key already allows the same at the same cost, so this may be acceptable, but Section 5.4 should say so. Deriving the address from the Medallion without the solution and nonce would remove the choice within one key.
6. **Cost is set by `(n, k)` alone.** There is no difficulty target as in Zcash, so the cost of a Medallion can only change in the large steps shown in Section 3.

## 6. Limits of This Trial

- The solver is plain and single-threaded. Tuned solvers for (200, 9) and (144, 5) are several times faster and use less memory, and GPU and ASIC solvers exist for both. The table is what an honest node pays with this code. It is not an estimate of an attacker's cost.
- The solver limits each table to twice the initial list (or 65,536 rows if that is more) and drops pairs whose remaining bits are all zero, as other solvers do. In rare cases it can therefore miss a solution. A verifier accepts any valid solution, so this affects only which solution is found.
- Measured on one machine, under load, on macOS only. Nothing was measured on Linux.
- The worker pool of WP 2.1 (bounded cores and memory, kept off the cell path) is not written. `Solver::solve` runs to completion on the calling thread and cannot be interrupted.
- The crate does not check signatures or block hashes. The vectors use arbitrary bytes in the signature field.

## 7. How It Was Checked

- **Zcash vectors.** With the personalization set to `ZcashPoW`, the verifier accepts all 46 published valid solutions at (96, 5), (200, 9), and (144, 5), rejects the 9 published invalid ones, and accepts the solutions of Zcash mainnet block 415000 and the regtest genesis block after unpacking them. The solver finds exactly the published set of solutions for all 21 published inputs, including the one with none. This shows the algorithm matches Zcash's. It is not conformance of the Medallion construction, whose personalization and nonce differ.
- **A second implementation.** `testdata/gen/pow_vectors.py` is a separate Python solver and verifier for the Medallion construction. It wrote `medallion_pow.json`: 16 cases at (48, 5), (72, 5), and (96, 5). The Rust solver finds the same nonce and the same solutions in every case, and the encodings are equal.
- **Unit tests.** Solve and verify for 40 seeds; changed index, swapped subtrees at every level, duplicated indices, wrong count, and out-of-range index rejected with the expected reason; encoding round trip; wrong lengths and nonzero padding rejected; 20,000 pseudo-random byte strings decoded without a panic. This last test is a fixed sequence and not a fuzzer.
- The two solver tests at (200, 9) and (144, 5) are marked `ignore` because of their time and memory. Run them with `cargo test --release -p fsp-pow -- --ignored`.
