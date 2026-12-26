# Wide-block cipher trial (WP 0.3)

Date: 2026-12-24. Platform: Apple M4, macOS (Darwin 27.4), Rust 1.100.1, release build, one thread.

## Result

The `hctr2` crate, version 0.3.0 (BSD-3-Clause, by Eric Lagergren), implements HCTR2 with AES-256 and passes the reference vectors. On this machine it is far faster than the forwarding target needs. Nothing was measured on x86-64 or on Linux ARM, which are the server's real targets, so the trial is half done.

Dependency line: `hctr2 = { version = "0.3", default-features = false, features = ["aes", "zeroize"] }`.

The other candidate, `hctr2-rs` 0.11.3 (MIT or Apache-2.0), was not tried, because the first passed.

## Correctness

`core/fsp-proto/tests/hctr2_vectors.rs` checks encryption and decryption against 35 vectors: one for each combination of tweak length (0, 1, 16, 32, 47 bytes) and message length (16, 17, 31, 48, 128, 255, 512 bytes) in the reference set published at `github.com/google/hctr2`, file `test_vectors/ours/HCTR2/HCTR2_AES256.json`. They are in `testdata/vectors/hctr2_aes256.json`. All pass.

The reference set has no vector at the 1,019-byte length of a cell body. A second test checks that one cipher instance reused across 50 cell-sized messages with 32-byte tweaks gives the same output as 50 fresh instances, since the library caches work by tweak length.

## Speed

Measured with `cargo run --release -p fsp-proto --example cell_speed`, 200,000 cells per row, two runs. The figures are the whole per-cell cost of each step as implemented in `fsp-proto`, not of HCTR2 alone: they include the SHA-256 that advances the chain value and, where it applies, the `secretbox` operation.

| Step | Cells per second | Mbit/s |
|---|---|---|
| Middle seller, away from customer (remove a layer, fail to open) | 756,000 to 803,000 | 6,200 to 6,600 |
| Middle seller, toward customer (add a layer) | 3,440,000 to 3,500,000 | 28,200 to 28,600 |
| Last seller, cell addressed to it (remove a layer, open) | 481,000 to 505,000 | 3,900 to 4,100 |
| Last seller, originating (seal, add a layer) | 499,000 to 503,000 | 4,100 |
| Customer, sealing for the third of three sellers | 379,000 to 384,000 | 3,100 |

The target of 1 Gbit/s is about 122,000 cells per second in each direction at each hop. The slowest seller step here is four times that on one core.

Two things stand out. The wide-block layer itself is the cheap part: adding a layer runs at 3.4 million cells per second. The cost is in `secretbox`. A middle seller pays for a failed attempt to open every cell that passes away from the customer, because that attempt is how it learns the cell is not for it.

## Limits and open points

- **Not measured on the server's targets.** The crate selects AES and carry-less multiplication instructions at run time and has a software fallback. A machine without those instructions would be much slower. This has to be measured on x86-64 and on Linux ARM before WP 0.3 can be called finished.
- **The crate contains `unsafe`** in its hardware-accelerated AES path. The workspace forbids `unsafe` in our own code, not in dependencies. An audit of the project should count this crate as in scope.
- **One maintainer, version 0.3.** Because the vectors are checked in and tested, replacing the crate later, or writing the construction from `aes` and `polyval`, would be caught by the same test.
- **Not constant-time by proof.** No timing analysis was done.
