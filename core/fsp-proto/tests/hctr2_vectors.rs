//! Checks the wide-block cipher that relay cells depend on against the
//! reference vectors for HCTR2 with AES-256.

use hctr2::Hctr2Aes256;
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn hctr2_aes256_reference_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/vectors/hctr2_aes256.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for (i, case) in cases.iter().enumerate() {
        let field = |k: &str| unhex(case[k].as_str().unwrap());
        let key: [u8; 32] = field("key").try_into().unwrap();
        let tweak = field("tweak");
        let plaintext = field("plaintext");
        let ciphertext = field("ciphertext");

        let mut data = plaintext.clone();
        Hctr2Aes256::new(&key)
            .seal_in_place(&mut data, &tweak)
            .unwrap();
        assert_eq!(data, ciphertext, "case {i}: encryption");
        Hctr2Aes256::new(&key)
            .open_in_place(&mut data, &tweak)
            .unwrap();
        assert_eq!(data, plaintext, "case {i}: decryption");
    }
}

/// One cipher instance is used for every cell of a route with tweaks of one
/// length. The library caches work by tweak length, so check that reuse
/// gives the same answers as fresh instances.
#[test]
fn a_reused_instance_matches_fresh_ones() {
    let key = [0x5A; 32];
    let mut reused = Hctr2Aes256::new(&key);
    for n in 0..50u8 {
        let tweak = [n; 32];
        let mut a = [n.wrapping_mul(3); 1019];
        let mut b = a;
        reused.seal_in_place(&mut a, &tweak).unwrap();
        Hctr2Aes256::new(&key)
            .seal_in_place(&mut b, &tweak)
            .unwrap();
        assert_eq!(a[..], b[..]);
        reused.open_in_place(&mut a, &tweak).unwrap();
        assert!(a.iter().all(|&x| x == n.wrapping_mul(3)));
    }
}
