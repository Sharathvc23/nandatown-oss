use nanda_evidence_signing::{Algorithm, MAX_PAYLOAD_BYTES, PinnedKey, Refusal, cose};
use serde_json::Value;
use sm_signing::{Signer, did_key, generate_secret, load_signer, multikey_encode};

fn corpus() -> Value {
    serde_json::from_str(include_str!("reference/cose-export.json")).unwrap()
}

fn pins(public: &[u8]) -> PinnedKey {
    let did = did_key(Algorithm::Ed25519, public);
    let kid = format!("{did}#{}", multikey_encode(Algorithm::Ed25519, public));
    PinnedKey::new("agent".into(), kid, did, public.to_vec()).unwrap()
}

fn signer() -> Box<dyn Signer> {
    load_signer(
        Algorithm::Ed25519,
        &generate_secret(Algorithm::Ed25519).unwrap(),
    )
    .unwrap()
}

#[test]
fn python_reference_exports_and_malformed_cases_have_the_recorded_verdicts() {
    let rows = corpus();
    let pin = pins(&hex::decode(rows["public_hex"].as_str().unwrap()).unwrap());
    let mut accepted = 0;
    let mut refused = 0;
    for row in rows["cases"].as_array().unwrap() {
        let message = hex::decode(row["encoded_hex"].as_str().unwrap()).unwrap();
        let checked = pin.verify_cose("agent", &message, None);
        assert_eq!(
            checked.is_ok(),
            row["accepted"].as_bool().unwrap(),
            "{}",
            row["id"]
        );
        if let Ok(checked) = checked {
            assert_eq!(
                checked.payload(),
                hex::decode(row["payload_hex"].as_str().unwrap()).unwrap()
            );
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((accepted, refused), (3, 24));
}

#[test]
fn rust_export_matches_the_python_canonical_export_exactly() {
    // Intentionally public deterministic test seed, never an operational key.
    let signer = load_signer(Algorithm::Ed25519, &(0..32).collect::<Vec<u8>>()).unwrap();
    let pin = pins(&signer.public_key_bytes());
    let rows = corpus();
    let row = &rows["cases"][0];
    let payload = hex::decode(row["payload_hex"].as_str().unwrap()).unwrap();
    let exported = pin.export_cose("agent", &payload, signer.as_ref()).unwrap();
    assert_eq!(
        exported,
        hex::decode(row["encoded_hex"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        pin.verify_cose("agent", &exported, None).unwrap().payload(),
        payload
    );
}

#[test]
fn export_and_import_preserve_payloads_at_cbor_and_profile_boundaries() {
    let signer = signer();
    let pin = pins(&signer.public_key_bytes());
    for size in [0, 1, 23, 24, 255, 256, 65_535, 65_536, MAX_PAYLOAD_BYTES] {
        let payload = vec![0xab; size];
        let exported = pin.export_cose("agent", &payload, signer.as_ref()).unwrap();
        assert!(exported.len() <= cose::MAX_ENVELOPE_BYTES);
        assert_eq!(
            pin.verify_cose("agent", &exported, None).unwrap().payload(),
            payload
        );
    }
    assert_eq!(
        pin.export_cose("agent", &vec![0; MAX_PAYLOAD_BYTES + 1], signer.as_ref()),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        pin.verify_cose("agent", &vec![0; cose::MAX_ENVELOPE_BYTES + 1], None),
        Err(Refusal::Malformed)
    );
}

#[test]
fn caller_and_signer_cannot_replace_an_independently_held_binding() {
    let signer = signer();
    let other = self::signer();
    let pin = pins(&signer.public_key_bytes());
    let payload = b"original evidence";
    assert_eq!(
        pin.export_cose("other-agent", payload, signer.as_ref()),
        Err(Refusal::Binding)
    );
    assert_eq!(
        pin.export_cose("agent", payload, other.as_ref()),
        Err(Refusal::Binding)
    );
    let message = pin.export_cose("agent", payload, signer.as_ref()).unwrap();
    assert_eq!(
        pin.verify_cose("other-agent", &message, None),
        Err(Refusal::Binding)
    );
    assert_eq!(
        pins(&other.public_key_bytes()).verify_cose("agent", &message, None),
        Err(Refusal::Binding)
    );
}

struct BrokenSigner {
    algorithm: Algorithm,
    public: Vec<u8>,
    fail: bool,
}

impl Signer for BrokenSigner {
    fn alg(&self) -> Algorithm {
        self.algorithm
    }
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public.clone()
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, sm_signing::Error> {
        if self.fail {
            Err(sm_signing::Error::Usage("test failure".into()))
        } else {
            Ok(vec![0; 64])
        }
    }
}

#[test]
fn unsupported_algorithms_and_failing_or_incorrect_signers_refuse() {
    let signer = signer();
    let public = signer.public_key_bytes();
    let pin = pins(&public);
    let mut broken = BrokenSigner {
        algorithm: Algorithm::MlDsa65,
        public,
        fail: false,
    };
    assert_eq!(
        pin.export_cose("agent", b"payload", &broken),
        Err(Refusal::Algorithm)
    );
    broken.algorithm = Algorithm::Ed25519;
    assert_eq!(
        pin.export_cose("agent", b"payload", &broken),
        Err(Refusal::Signature)
    );
    broken.fail = true;
    assert_eq!(
        pin.export_cose("agent", b"payload", &broken),
        Err(Refusal::Signature)
    );
}

#[test]
fn every_truncated_reference_and_advertised_overflow_refuses_without_panicking() {
    let rows = corpus();
    let public = hex::decode(rows["public_hex"].as_str().unwrap()).unwrap();
    let pin = pins(&public);
    let message = hex::decode(rows["cases"][0]["encoded_hex"].as_str().unwrap()).unwrap();
    for end in 0..message.len() {
        assert!(
            pin.verify_cose("agent", &message[..end], None).is_err(),
            "truncation {end}"
        );
    }
    for byte in 0..=255 {
        assert!(pin.verify_cose("agent", &[byte], None).is_err());
    }
    for input in [
        &[
            0xd2, 0x84, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ][..],
        &[0xd2, 0x84, 0x5f, 0xff][..], // indefinite protected byte string
        &[0xd2, 0x9f, 0xff][..],       // indefinite outer array
        &[0xd2, 0x84, 0x43, 0xbf, 0xff, 0xff][..], // indefinite header map
    ] {
        assert!(pin.verify_cose("agent", input, None).is_err());
    }
}
