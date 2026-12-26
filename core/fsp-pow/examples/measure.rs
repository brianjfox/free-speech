//! Times the solver and the verifier at one parameter set.
//!
//! ```text
//! cargo run --release -p fsp-pow --example measure -- N K RUNS
//! ```
//!
//! Each run is one pass of one solver, which keeps its tables between runs,
//! over a new seed with nonce zero. The
//! program prints one line per run and a summary. It does not measure
//! memory. Run it under `/usr/bin/time -l` (macOS) or `/usr/bin/time -v`
//! (Linux) for the peak resident set size.

use std::hint::black_box;
use std::time::{Duration, Instant};

use fsp_pow::{Params, Solution, Solver, seed, verify};

fn main() {
    let args: Vec<u32> = std::env::args()
        .skip(1)
        .map(|arg| arg.parse().expect("arguments are numbers: N K RUNS"))
        .collect();
    let [n, k, runs] = args[..] else {
        eprintln!("usage: measure N K RUNS");
        std::process::exit(2);
    };
    let params = Params::new(n, k).expect("unsupported parameters");
    let mut solver = Solver::new(params).expect("digit too wide for the solver");

    let mut solve_times = Vec::new();
    let mut solved: Vec<(fsp_pow::Seed, Solution)> = Vec::new();
    let mut solutions = 0usize;
    let mut empty = 0u32;
    for run in 0..runs {
        let seed = seed(&[run as u8; 32], &[(run >> 8) as u8; 32], &[0x5a; 64]);
        let start = Instant::now();
        let found = solver.solve_with_nonce(&seed, 0);
        let elapsed = start.elapsed();
        println!("run {run}: {elapsed:?}, {} solutions", found.len());
        solve_times.push(elapsed);
        solutions += found.len();
        empty += u32::from(found.is_empty());
        if let Some(solution) = found.into_iter().next() {
            solved.push((seed, solution));
        }
    }

    solve_times.sort();
    let total: Duration = solve_times.iter().sum();
    println!("parameters: ({n}, {k})");
    println!("solver runs: {runs}");
    println!(
        "solve time per run: mean {:?}, least {:?}, most {:?}",
        total / runs,
        solve_times[0],
        solve_times[solve_times.len() - 1]
    );
    println!(
        "solutions per run: {:.2}; runs with none: {empty} of {runs}",
        solutions as f64 / f64::from(runs)
    );
    println!("encoded solution: {} bytes", params.solution_len());

    if solved.is_empty() {
        println!("verify time: no solution to verify");
        return;
    }
    let repeats = 2000usize.div_ceil(solved.len());
    let start = Instant::now();
    for _ in 0..repeats {
        for (seed, solution) in &solved {
            assert!(verify(params, black_box(seed), black_box(solution)));
        }
    }
    let checks = (repeats * solved.len()) as u32;
    println!(
        "verify time: mean {:?} over {checks} checks of {} solutions",
        start.elapsed() / checks,
        solved.len()
    );
}
