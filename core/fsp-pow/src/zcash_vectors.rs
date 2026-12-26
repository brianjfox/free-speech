//! Checks the solver, the verifier, and the index packing against the test
//! vectors of the Zcash project in `testdata/vectors/equihash_zcash.json`.
//!
//! Those vectors use the personalization string `ZcashPoW` and a 32-byte
//! nonce. They show that the algorithm here is the one Zcash implements.
//! They say nothing about the Medallion construction built on it, which uses
//! a different personalization string and nonce.

use std::string::String;
use std::vec::Vec;

use serde_json::Value;

use crate::leaf::LeafHasher;
use crate::{Params, PowError, pack_indices, solve, unpack_indices, verify};

fn document() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/vectors/equihash_zcash.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(doc["personalization"], "ZcashPoW");
    doc
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn params(case: &Value) -> Params {
    let n = case["n"].as_u64().unwrap() as u32;
    let k = case["k"].as_u64().unwrap() as u32;
    Params::new(n, k).unwrap()
}

fn indices(value: &Value) -> Vec<u32> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|index| index.as_u64().unwrap() as u32)
        .collect()
}

fn hasher(case: &Value) -> LeafHasher {
    let input = case["input"].as_str().unwrap().as_bytes();
    let nonce = unhex(case["nonce"].as_str().unwrap());
    assert_eq!(nonce.len(), 32);
    LeafHasher::new(params(case), b"ZcashPoW", &[input, &nonce])
}

fn label(case: &Value) -> String {
    std::format!(
        "({}, {}) {} {}",
        case["n"],
        case["k"],
        case["input"],
        case["nonce"]
    )
}

#[test]
fn valid_solutions_are_accepted() {
    let doc = document();
    let cases = doc["valid"].as_array().unwrap();
    assert_eq!(cases.len(), 21);
    let mut checked = 0;
    for case in cases {
        let hasher = hasher(case);
        for solution in case["solutions"].as_array().unwrap() {
            assert_eq!(
                verify::check_indices(params(case), &hasher, &indices(solution)),
                Ok(()),
                "{}",
                label(case)
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 46);
}

#[test]
fn invalid_solutions_are_rejected() {
    let doc = document();
    let cases = doc["invalid"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let result =
            verify::check_indices(params(case), &hasher(case), &indices(&case["solution"]));
        // Where a solution is wrong in more than one way, the first fault
        // found depends on the order of the checks, which differs from the
        // Zcash crate's. Faults of order and of duplication are found first
        // by both.
        match case["zcash_error"].as_str().unwrap() {
            "OutOfOrder" => assert_eq!(result, Err(PowError::OutOfOrder)),
            "DuplicateIdxs" => assert_eq!(result, Err(PowError::DuplicateIndex)),
            "Collision" => assert!(matches!(
                result,
                Err(PowError::NoCollision | PowError::OutOfOrder)
            )),
            other => panic!("unknown error kind {other}"),
        }
    }
}

/// Runs the solver on every case at `(n, k)` and compares what it finds with
/// the listed solutions. Returns the number of cases.
fn solver_matches(n: u64, k: u64) -> usize {
    let doc = document();
    let mut cases = 0;
    for case in doc["valid"].as_array().unwrap() {
        if case["n"] != n || case["k"] != k {
            continue;
        }
        let mut expected: Vec<Vec<u32>> = case["solutions"]
            .as_array()
            .unwrap()
            .iter()
            .map(indices)
            .collect();
        expected.sort_unstable();
        let found = solve::Solver::new(params(case))
            .unwrap()
            .solve_indices(&hasher(case));
        assert_eq!(found, expected, "{}", label(case));
        cases += 1;
    }
    cases
}

#[test]
fn solver_finds_the_listed_solutions_at_96_5() {
    assert_eq!(solver_matches(96, 5), 11);
}

/// Five solver runs of about half a second each in a release build.
#[test]
#[ignore = "slow in a debug build; run with --release -- --ignored"]
fn solver_finds_the_listed_solutions_at_200_9() {
    assert_eq!(solver_matches(200, 9), 5);
}

/// Five solver runs of about seven seconds and 2.6 GB each in a release
/// build.
#[test]
#[ignore = "needs about 2.6 GB; run with --release -- --ignored"]
fn solver_finds_the_listed_solutions_at_144_5() {
    assert_eq!(solver_matches(144, 5), 5);
}

#[test]
fn packed_solutions_of_real_blocks_are_accepted() {
    let doc = document();
    let cases = doc["packed"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let params = params(case);
        let header = unhex(case["header"].as_str().unwrap());
        let nonce = unhex(case["nonce"].as_str().unwrap());
        let packed = unhex(case["solution"].as_str().unwrap());
        let indices = unpack_indices(params, &packed).unwrap();
        assert_eq!(pack_indices(params, &indices).unwrap(), packed);
        let hasher = LeafHasher::new(params, b"ZcashPoW", &[&header, &nonce]);
        assert_eq!(
            verify::check_indices(params, &hasher, &indices),
            Ok(()),
            "{}",
            case["name"]
        );
        // The same indices under this protocol's personalization string are
        // not a solution.
        let hasher = LeafHasher::new(params, crate::PERSONALIZATION, &[&header, &nonce]);
        assert!(verify::check_indices(params, &hasher, &indices).is_err());
    }
}
