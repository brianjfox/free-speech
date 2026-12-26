//! Checks the crate against `testdata/vectors/medallion_pow.json`, which a
//! separate Python implementation (`testdata/gen/pow_vectors.py`)
//! generates.

use fsp_pow::{PERSONALIZATION, Params, Seed, Solution, Solver, check, seed};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes<const N: usize>(case: &Value, key: &str) -> [u8; N] {
    unhex(case[key].as_str().unwrap()).try_into().unwrap()
}

#[test]
fn medallion_pow_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/vectors/medallion_pow.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(
        doc["personalization"].as_str().unwrap().as_bytes(),
        PERSONALIZATION
    );
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 16);
    let (mut retried, mut several) = (0, 0);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let params = Params::new(
            case["n"].as_u64().unwrap() as u32,
            case["k"].as_u64().unwrap() as u32,
        )
        .unwrap();
        let expected_seed = Seed(bytes(case, "seed"));
        let computed = seed(
            &bytes(case, "block_hash"),
            &bytes(case, "public_key"),
            &bytes(case, "signature"),
        );
        assert_eq!(computed, expected_seed, "{name}: seed");

        let nonce = case["nonce"].as_u64().unwrap() as u32;
        let expected: Vec<Solution> = case["solutions_at_nonce"]
            .as_array()
            .unwrap()
            .iter()
            .map(|indices| Solution {
                nonce,
                indices: indices
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|index| index.as_u64().unwrap() as u32)
                    .collect(),
            })
            .collect();
        retried += u32::from(nonce > 0);
        several += u32::from(expected.len() > 1);

        // The solver finds no solution below the nonce, and exactly the
        // listed solutions at it.
        let mut solver = Solver::new(params).unwrap();
        for earlier in 0..nonce {
            assert!(
                solver.solve_with_nonce(&computed, earlier).is_empty(),
                "{name}: nonce {earlier}"
            );
        }
        assert_eq!(
            solver.solve_with_nonce(&computed, nonce),
            expected,
            "{name}: solutions"
        );
        assert_eq!(
            solver.solve(&computed).as_ref(),
            expected.first(),
            "{name}: first solution"
        );
        for solution in &expected {
            assert_eq!(check(params, &computed, solution), Ok(()), "{name}: check");
        }

        // The encoding of the first solution.
        let encoded = unhex(case["solution"].as_str().unwrap());
        assert_eq!(
            expected[0].encode(params).unwrap(),
            encoded,
            "{name}: encoding"
        );
        assert_eq!(
            Solution::decode(params, &encoded).as_ref(),
            Ok(&expected[0]),
            "{name}: decoding"
        );
    }
    assert!(retried > 0 && several > 0);
}
