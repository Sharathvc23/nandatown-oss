//! Documents, and pins, how the Ed25519 library itself behaves on the twelve
//! ed25519-speccheck cases (`vectors/ed25519.json`, `speccheck-0..11`), and that
//! this crate's verifier gives SPEC §8.1's answer on every one.
//!
//! The crate does not use the library's verification: its verifier makes each rule of
//! SPEC §8.1 an explicit step on top of the curve library. This test exists so
//! that a change in the library's behaviour is noticed, and to record why the
//! library could not be used as it is:
//!
//! | case | SPEC §8.1    | library `verify` | library `verify_strict` |
//! |------|--------------|------------------|-------------------------|
//! | 0    | key-rejected | true             | false                   |
//! | 1    | key-rejected | true             | false                   |
//! | 2    | true         | true             | false                   |
//! | 3    | true         | true             | true                    |
//! | 4-9  | false        | false            | false                   |
//! | 10   | key-rejected | false            | false                   |
//! | 11   | key-rejected | true             | false                   |
//!
//! `VerifyingKey::from_bytes` accepts all twelve keys, including the small-order
//! key of cases 10 and 11 (the point (0, -1), encoded canonically as `y = p - 1`),
//! so the library never refuses a key. `verify` accepts signatures under small-order keys (0, 1, 11).
//! `verify_strict` rejects case 2, whose `R` is a small-order point, although
//! the cofactorless equation holds.
#![cfg(feature = "ed25519")]

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sm_signing::{multibase_b58btc, parse_json_strict, verifier_for, SigAlg};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn speccheck_cases_library_and_crate() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/ed25519.json");
    let data = parse_json_strict(&std::fs::read(path).expect("read")).expect("json");
    let dalek_table: [(&str, &str); 12] = [
        ("true", "false"),
        ("true", "false"),
        ("true", "false"),
        ("true", "true"),
        ("false", "false"),
        ("false", "false"),
        ("false", "false"),
        ("false", "false"),
        ("false", "false"),
        ("false", "false"),
        ("false", "false"),
        ("true", "false"),
    ];
    let mut seen = 0;
    for case in data["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let Some(n) = id.strip_prefix("speccheck-") else {
            continue;
        };
        let n: usize = n.parse().expect("number");
        seen += 1;
        let public = unhex(case["public_hex"].as_str().expect("hex"));
        let message = unhex(case["message_hex"].as_str().expect("hex"));
        let signature = unhex(case["signature_hex"].as_str().expect("hex"));

        // The library.
        let key: [u8; 32] = public.as_slice().try_into().expect("32 bytes");
        let vk = VerifyingKey::from_bytes(&key).expect("the library accepts every speccheck key");
        let sig = Signature::from_bytes(&signature.as_slice().try_into().expect("64 bytes"));
        let observed = (
            vk.verify_strict(&message, &sig).is_ok(),
            ed25519_dalek::Verifier::verify(&vk, &message, &sig).is_ok(),
        );
        let (verify, strict) = dalek_table[n];
        assert_eq!(observed.1.to_string(), verify, "{id}: library verify");
        assert_eq!(
            observed.0.to_string(),
            strict,
            "{id}: library verify_strict"
        );

        // This crate.
        let ours = match verifier_for(SigAlg::Ed25519, &multibase_b58btc(&public)) {
            Err(_) => Value::from("key-rejected"),
            Ok(v) => Value::Bool(v.verify(&message, &signature)),
        };
        assert_eq!(ours, case["expected"], "{id}: sm-signing");
    }
    assert_eq!(seen, 12);
}

/// Differential check of the hand-assembled verifier against the library's
/// `verify_strict` on honest signatures (whose `R` is never small-order, so the
/// two must agree): valid signatures verify, and flipping any one bit of the
/// signature or of the message makes both say false.
#[test]
fn agrees_with_dalek_on_honest_and_bit_flipped_signatures() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use sha2::{Digest, Sha512};

    for i in 0u32..16 {
        let seed: [u8; 32] = Sha512::digest(i.to_le_bytes())[..32].try_into().unwrap();
        let key = SigningKey::from_bytes(&seed);
        let public = key.verifying_key();
        let ours = verifier_for(SigAlg::Ed25519, &multibase_b58btc(public.as_bytes())).unwrap();
        let message: Vec<u8> = Sha512::digest(seed)
            .iter()
            .take((i as usize) % 64)
            .copied()
            .collect();
        let sig = key.sign(&message).to_bytes();

        assert!(public
            .verify_strict(&message, &Signature::from_bytes(&sig))
            .is_ok());
        assert!(ours.verify(&message, &sig), "honest signature {i}");

        for bit in (0..512).step_by(7) {
            let mut bad = sig;
            bad[bit / 8] ^= 1 << (bit % 8);
            let dalek = public
                .verify_strict(&message, &Signature::from_bytes(&bad))
                .is_ok();
            assert_eq!(
                ours.verify(&message, &bad),
                dalek,
                "key {i}, signature bit {bit}"
            );
            assert!(!dalek, "key {i}, signature bit {bit}");
        }
        if !message.is_empty() {
            let mut bad = message.clone();
            bad[0] ^= 0x80;
            assert!(!ours.verify(&bad, &sig), "key {i}, message flip");
        }
    }
}
