use nanda_evidence_signing::{Algorithm, MAX_PAYLOAD_BYTES, PinnedKey, Proof, Refusal};
use serde_json::{Value, json};
use sm_signing::{Signer, did_key, generate_secret, load_signer, multikey_encode};

fn pins(agent: &str, public: &[u8]) -> (PinnedKey, String, String) {
    let did = did_key(Algorithm::Ed25519, public);
    let kid = format!("{did}#{}", multikey_encode(Algorithm::Ed25519, public));
    let pin = PinnedKey::new(agent.into(), kid.clone(), did.clone(), public.to_vec()).unwrap();
    (pin, kid, did)
}

fn signer() -> Box<dyn Signer> {
    load_signer(
        Algorithm::Ed25519,
        &generate_secret(Algorithm::Ed25519).unwrap(),
    )
    .unwrap()
}

fn proof<'a>(kid: &'a str, did: &'a str, bytes: &'a [u8], sig: &'a [u8]) -> Proof<'a> {
    Proof {
        algorithm: Algorithm::Ed25519,
        key_id: kid,
        controller: did,
        payload: bytes,
        signature: sig,
    }
}

#[test]
fn all_104_native_identity_reference_signatures_verify_over_original_bytes() {
    let text = include_str!("reference/native-signatures.jsonl");
    let mut count = 0;
    for line in text.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let public = hex::decode(row["public"].as_str().unwrap()).unwrap();
        let sig = hex::decode(row["signature"].as_str().unwrap()).unwrap();
        let bytes = row["canonical"].as_str().unwrap().as_bytes();
        let (pin, kid, did) = pins("native-agent", &public);
        assert_eq!(
            pin.verify_exact("native-agent", proof(&kid, &did, bytes, &sig), None)
                .unwrap()
                .payload(),
            bytes
        );
        let mut changed = bytes.to_vec();
        changed.push(b' ');
        assert_eq!(
            pin.verify_exact("native-agent", proof(&kid, &did, &changed, &sig), None),
            Err(Refusal::Signature)
        );
        count += 1;
    }
    assert_eq!(count, 104);
}

#[test]
fn shared_ed25519_verification_vectors_keep_their_expected_verdicts() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../vendor/sm-signing/vectors/ed25519.json"
    ))
    .unwrap();
    let mut count = 0;
    for row in corpus["cases"].as_array().unwrap() {
        if row["op"] != "verify" {
            continue;
        }
        let public = hex::decode(row["public_hex"].as_str().unwrap()).unwrap();
        let bytes = hex::decode(row["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(row["signature_hex"].as_str().unwrap()).unwrap();
        let did = did_key(Algorithm::Ed25519, &public);
        let kid = format!("{did}#{}", multikey_encode(Algorithm::Ed25519, &public));
        let pin = PinnedKey::new("native-agent".into(), kid.clone(), did.clone(), public);
        if row["expected"] == "key-rejected" {
            assert!(pin.is_err(), "{}", row["id"]);
        } else {
            let verified = pin
                .unwrap()
                .verify_exact("native-agent", proof(&kid, &did, &bytes, &sig), None)
                .is_ok();
            assert_eq!(
                verified,
                row["expected"].as_bool().unwrap(),
                "{}",
                row["id"]
            );
        }
        count += 1;
    }
    assert!(
        count >= 10,
        "the imported corpus must not silently become empty"
    );
}

#[test]
fn exact_bytes_survive_while_float_integer_unicode_and_domain_changes_refuse() {
    let signer = signer();
    let (pin, kid, did) = pins("native-agent", &signer.public_key_bytes());
    let bytes = "{\"issued_at\":1893456000.0,\"name\":\"é\"}".as_bytes();
    let sig = signer.sign(bytes).unwrap();
    assert!(
        pin.verify_exact("native-agent", proof(&kid, &did, bytes, &sig), None)
            .is_ok()
    );
    for changed in [
        "{\"issued_at\":1893456000,\"name\":\"é\"}",
        "{\"issued_at\":1893456000.0,\"name\":\"e\u{301}\"}",
        "other-profile\0{\"issued_at\":1893456000.0,\"name\":\"é\"}",
    ] {
        assert_eq!(
            pin.verify_exact(
                "native-agent",
                proof(&kid, &did, changed.as_bytes(), &sig),
                None
            ),
            Err(Refusal::Signature)
        );
    }
}

#[test]
fn offered_agent_key_controller_and_signature_cannot_replace_pins() {
    let signer = signer();
    let other = self::signer();
    let (pin, kid, did) = pins("native-agent", &signer.public_key_bytes());
    let (_, other_kid, other_did) = pins("other-agent", &other.public_key_bytes());
    let bytes = b"opaque signed bytes";
    let sig = signer.sign(bytes).unwrap();
    assert_eq!(
        pin.verify_exact("other-agent", proof(&kid, &did, bytes, &sig), None),
        Err(Refusal::Binding)
    );
    assert_eq!(
        pin.verify_exact("native-agent", proof(&other_kid, &did, bytes, &sig), None),
        Err(Refusal::Binding)
    );
    assert_eq!(
        pin.verify_exact("native-agent", proof(&kid, &other_did, bytes, &sig), None),
        Err(Refusal::Binding)
    );
    assert_eq!(
        pin.verify_exact(
            "native-agent",
            proof(&kid, &did, bytes, &other.sign(bytes).unwrap()),
            None
        ),
        Err(Refusal::Signature)
    );
}

#[test]
fn algorithms_signature_lengths_payload_bounds_and_weak_keys_fail_closed() {
    let signer = signer();
    let (pin, kid, did) = pins("native-agent", &signer.public_key_bytes());
    let sig = signer.sign(b"x").unwrap();
    for alg in [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87] {
        let mut offered = proof(&kid, &did, b"x", &sig);
        offered.algorithm = alg;
        assert_eq!(
            pin.verify_exact("native-agent", offered, None),
            Err(Refusal::Algorithm)
        );
    }
    for len in [0, 1, 63, 65, 128] {
        assert_eq!(
            pin.verify_exact("native-agent", proof(&kid, &did, b"x", &vec![0; len]), None),
            Err(Refusal::Malformed)
        );
    }
    assert_eq!(
        pin.verify_exact(
            "native-agent",
            proof(&kid, &did, &vec![0; MAX_PAYLOAD_BYTES + 1], &sig),
            None
        ),
        Err(Refusal::Malformed)
    );
    for key in [vec![0; 32], vec![1], vec![255; 32]] {
        assert!(PinnedKey::new("a".into(), kid.clone(), did.clone(), key).is_err());
    }
    assert!(PinnedKey::new(String::new(), kid, did, signer.public_key_bytes()).is_err());
}

#[test]
fn web_resolution_requires_explicit_policy_and_pinned_current_key_relationship() {
    let signer = signer();
    let public = signer.public_key_bytes();
    let did = "did:web:evidence.example";
    let kid = format!("{did}#key-1");
    let pin = PinnedKey::new(
        "native-agent".into(),
        kid.clone(),
        did.into(),
        public.clone(),
    )
    .unwrap();
    let bytes = b"opaque evidence";
    let sig = signer.sign(bytes).unwrap();
    assert_eq!(
        pin.verify_exact("native-agent", proof(&kid, did, bytes, &sig), None),
        Err(Refusal::Resolution)
    );
    let document = json!({"id":did,"verificationMethod":[{"id":kid,"controller":did,"type":"Multikey",
        "publicKeyMultibase":multikey_encode(Algorithm::Ed25519,&public)}],"assertionMethod":[kid]});
    let fetch = |url: &str| -> Result<Vec<u8>, sm_signing::FetchError> {
        assert_eq!(url, "https://evidence.example/.well-known/did.json");
        Ok(serde_json::to_vec(&document).unwrap())
    };
    assert!(
        pin.verify_exact("native-agent", proof(&kid, did, bytes, &sig), Some(&fetch))
            .is_ok()
    );
    for mutated in [
        json!({"id":did}),
        {
            let mut doc = document.clone();
            doc["assertionMethod"] = json!([]);
            doc
        },
        {
            let mut doc = document.clone();
            doc["verificationMethod"][0]["controller"] = json!("did:web:other.example");
            doc
        },
        {
            let mut doc = document.clone();
            doc["verificationMethod"][0]["publicKeyMultibase"] = json!(multikey_encode(
                Algorithm::Ed25519,
                &self::signer().public_key_bytes()
            ));
            doc
        },
    ] {
        let fetch = |_: &str| -> Result<Vec<u8>, sm_signing::FetchError> {
            Ok(serde_json::to_vec(&mutated).unwrap())
        };
        assert!(
            pin.verify_exact("native-agent", proof(&kid, did, bytes, &sig), Some(&fetch))
                .is_err()
        );
    }
}
