//! This crate's own API tests: round trips at every ML-DSA level, hostile input,
//! caller mistakes, the binding store, and behaviour with a backend compiled out.

use serde_json::{json, Value};
use sm_signing::*;

/// A small deterministic generator for mutation tests (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

#[test]
fn enum_strings_and_suite_field() {
    assert_eq!(
        SigAlg::ALL.map(SigAlg::as_str),
        ["ed25519", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]
    );
    assert_eq!(SigAlg::parse("ML-DSA-65"), None);
    assert_eq!(Policy::PqRequired.as_str(), "pq-required");
    assert!(Policy::parse("strict").is_err());
    assert_eq!(Policy::parse("auto").ok(), Some(Policy::Auto));
    assert_eq!(PqStatus::NotChecked.as_str(), "not-checked");
    assert_eq!(KeySource::Inline.as_str(), "inline");
    assert_eq!(Reason::CanonicalizerError.as_str(), "canonicalizer-error");
    let field = suite_field(SigAlg::MlDsa65);
    assert_eq!(field.get("signature_suite"), Some(&"ml-dsa-65"));
    assert_eq!(field.get("alg_agility"), Some(&"v1"));
}

#[test]
fn caller_mistakes_are_errors() {
    let store = InMemoryBindingStore::new();
    let opts = VerifyOptions {
        binding_store: Some(&store),
        ..VerifyOptions::new(true)
    };
    assert!(matches!(
        verify_hybrid(None, None, &opts),
        Err(Error::Usage(_))
    ));

    // A container that needs canonical bytes, but none were given.
    let container = json!({"v": 1, "signatures": [{
        "alg": "ml-dsa-65", "kid": format!("sha256:{}", "0".repeat(64)), "sig": "AAAA"
    }]});
    assert!(matches!(
        verify_hybrid(Some(&container), None, &VerifyOptions::new(true)),
        Err(Error::Usage(_))
    ));
    // Under `classical` the bytes are not needed.
    let classical = VerifyOptions {
        policy: Policy::Classical,
        ..VerifyOptions::new(true)
    };
    assert!(verify_hybrid(Some(&container), None, &classical).is_ok());
}

#[test]
fn hostile_containers_never_panic_or_error() {
    let kid = format!("sha256:{}", "a".repeat(64));
    let mut deep = json!([]);
    for _ in 0..200 {
        deep = json!([deep]);
    }
    let wide: Vec<Value> = (0..5000).map(|_| json!([])).collect();
    let huge = "A".repeat(10_000_000);
    let hostile = vec![
        json!(null),
        json!(true),
        json!(1),
        json!("container"),
        json!([]),
        json!({}),
        json!({"v": 1}),
        json!({"v": 1.0000001, "signatures": [{}]}),
        json!({"v": 9_007_199_254_740_993_u64, "signatures": [{}]}),
        json!({"v": -1, "signatures": [{}]}),
        json!({"v": 1, "signatures": []}),
        json!({"v": 1, "signatures": [null]}),
        json!({"v": 1, "signatures": [[]]}),
        json!({"v": 1, "signatures": [{"alg": 7}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65"}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid, "sig": huge}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid, "sig": "", "pub": huge}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid, "sig": "", "pub": "z"}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid, "sig": "", "pub": "zé"}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid, "sig": "", "x": deep}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid, "sig": "", "x": wide}]}),
        json!({"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": kid, "sig": ""}], "extra": {"é": [1e300]}}),
        json!({"v": 1, "signatures": [{"alg": "ed25519", "kid": kid, "sig": ""}]}),
    ];
    let store = InMemoryBindingStore::new();
    let subject = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
    let resolver =
        |_: SigAlg, _: &str| -> Result<Option<Vec<u8>>, CallbackError> { Ok(Some(vec![0u8; 5])) };
    for container in &hostile {
        for policy in [Policy::Classical, Policy::Auto, Policy::PqRequired] {
            for with_extras in [false, true] {
                let opts = VerifyOptions {
                    policy,
                    resolver: with_extras.then_some(&resolver as &KeyResolver<'_>),
                    binding_store: with_extras.then_some(&store as &dyn BindingStore),
                    subject: with_extras.then_some(subject),
                    trust_inline_pub: with_extras,
                    pin_new: with_extras,
                    ..VerifyOptions::new(true)
                };
                let result =
                    verify_hybrid(Some(container), Some(CanonicalSource::Bytes(b"{}")), &opts)
                        .expect("never an error for hostile data");
                if policy != Policy::Classical && !container.is_null() {
                    assert!(
                        result.pq_status != PqStatus::Verified,
                        "{container}: {result:?}"
                    );
                }
            }
        }
        let binding =
            json!({"type": "sm-signing/key-binding/v1", "subject": subject, "hybrid": container});
        let result = verify_key_binding(&binding, &KeyBindingOptions::default()).expect("no error");
        assert!(!result.accepted);
        assert!(
            !verify_key_binding(container, &KeyBindingOptions::default())
                .expect("no error")
                .accepted
        );
    }
    assert!(
        store.bindings().is_empty(),
        "nothing is pinned from hostile data"
    );
}

#[test]
fn hostile_subjects_are_rejections() {
    let store = InMemoryBindingStore::new();
    for subject in [
        "",
        "alice",
        "did:key:",
        "did:key:z",
        &"did:key:z".repeat(10_000),
        "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVé",
    ] {
        let opts = VerifyOptions {
            binding_store: Some(&store),
            subject: Some(subject),
            ..VerifyOptions::new(true)
        };
        let result = verify_hybrid(None, None, &opts).expect("no error");
        assert_eq!(result.reason, Reason::InvalidSubject);
        assert!(!result.accepted);
    }
}

#[test]
fn strict_json_random_bytes_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let alphabet = b"{}[]\":,\\ u0123456789abcdefeE.+-tfnrl\xc3\xa9\xff\x00\n";
    for _ in 0..20_000 {
        let len = rng.below(64);
        let bytes: Vec<u8> = (0..len)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect();
        let _ = parse_json_strict(&bytes);
    }
}

#[test]
fn binding_store_pin_is_compare_and_set() {
    let store = std::sync::Arc::new(InMemoryBindingStore::with_clock(Box::new(|| 1.5)));
    let subject = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
    let handles: Vec<_> = (0..16)
        .map(|i| {
            let store = std::sync::Arc::clone(&store);
            std::thread::spawn(move || {
                let kid = format!("sha256:{:064x}", i);
                store.pin(subject, SigAlg::MlDsa65, &kid, None).is_ok()
            })
        })
        .collect();
    let wins = handles
        .into_iter()
        .map(|h| h.join().expect("thread"))
        .filter(|&won| won)
        .count();
    assert_eq!(wins, 1);
    let pinned = store.bindings();
    assert_eq!(pinned.len(), 1);
    assert_eq!(pinned[0].first_seen, 1.5);
    // The same key again returns the original record.
    let again = store
        .pin(subject, pinned[0].alg, &pinned[0].kid, Some("ignored"))
        .expect("same key");
    assert_eq!(again, pinned[0]);
}

#[cfg(all(feature = "ed25519", feature = "pq"))]
mod with_backends {
    use super::*;

    const LEVELS: [SigAlg; 3] = [SigAlg::MlDsa44, SigAlg::MlDsa65, SigAlg::MlDsa87];

    fn fresh(alg: SigAlg) -> Box<dyn Signer> {
        load_signer(alg, &generate_secret(alg).expect("secret")).expect("signer")
    }

    /// A signed object in the style of the interop CLI, and its Ed25519 signer.
    fn signed(pq: &[&dyn Signer], include_pub: bool) -> (Value, Box<dyn Signer>) {
        let ed = fresh(SigAlg::Ed25519);
        let prepared = prepare_container(pq, include_pub).expect("prepare");
        let mut object = json!({"issuer": did_key(SigAlg::Ed25519, &ed.public_key_bytes()), "ext": {"pq": prepared.clone()}});
        let input = canonical_binding_bytes(&object).expect("canonical");
        let completed = complete_container(&prepared, pq, &input).expect("complete");
        assert_eq!(strip_signatures(&completed).expect("strip"), prepared);
        object["ext"]["pq"] = completed;
        (object, ed)
    }

    fn check(object: &Value, opts: &VerifyOptions<'_>) -> HybridResult {
        let canonicalize = |stripped: &Value| -> Result<Vec<u8>, CallbackError> {
            let mut o = object.clone();
            o["ext"]["pq"] = stripped.clone();
            Ok(canonical_binding_bytes(&o)?)
        };
        verify_hybrid(
            Some(&object["ext"]["pq"]),
            Some(CanonicalSource::Function(&canonicalize)),
            opts,
        )
        .expect("verify")
    }

    #[test]
    fn hybrid_round_trip_every_level() {
        for alg in LEVELS {
            let pq = fresh(alg);
            let (object, _) = signed(&[pq.as_ref()], true);
            let auto = check(&object, &VerifyOptions::new(true));
            assert!(auto.accepted, "{alg}");
            assert_eq!(auto.key_source, Some(KeySource::Inline));

            let strict = VerifyOptions {
                policy: Policy::PqRequired,
                ..VerifyOptions::new(true)
            };
            let untrusted = check(&object, &strict);
            assert!(!untrusted.accepted);
            assert_eq!(untrusted.reason, Reason::KeyUntrusted);

            let public = pq.public_key_bytes();
            let resolver = |a: SigAlg, kid: &str| -> Result<Option<Vec<u8>>, CallbackError> {
                Ok((a == alg && kid == key_id(&public)).then(|| public.clone()))
            };
            let trusted = check(
                &object,
                &VerifyOptions {
                    resolver: Some(&resolver),
                    ..strict
                },
            );
            assert!(trusted.accepted, "{alg}: {trusted:?}");
            assert_eq!(trusted.key_source, Some(KeySource::Resolver));

            // Any change to the signed content breaks the ML-DSA signature.
            let mut tampered = object.clone();
            tampered["issuer"] =
                Value::from("did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd");
            let bad = check(&tampered, &VerifyOptions::new(true));
            assert!(!bad.accepted);
            assert_eq!(bad.reason, Reason::BadSignature);

            // The classical result is required under every policy.
            assert!(!check(&object, &VerifyOptions::new(false)).accepted);
        }
    }

    #[test]
    fn hybrid_multi_signer_and_pin_new_picks_strongest() {
        let (a, b, c) = (
            fresh(SigAlg::MlDsa87),
            fresh(SigAlg::MlDsa44),
            fresh(SigAlg::MlDsa65),
        );
        let signers: [&dyn Signer; 3] = [b.as_ref(), a.as_ref(), c.as_ref()];
        let (object, ed) = signed(&signers, true);
        let subject = did_key(SigAlg::Ed25519, &ed.public_key_bytes());
        let store = InMemoryBindingStore::new();
        let result = check(
            &object,
            &VerifyOptions {
                binding_store: Some(&store),
                subject: Some(&subject),
                pin_new: true,
                ..VerifyOptions::new(true)
            },
        );
        assert!(result.accepted);
        let pinned = result.binding.expect("pinned");
        assert_eq!(pinned.alg, SigAlg::MlDsa87);
        assert_eq!(pinned.kid, key_id(&a.public_key_bytes()));
        assert_eq!(store.bindings(), vec![pinned]);

        // Container removed: the pin makes `auto` reject.
        let opts = VerifyOptions {
            binding_store: Some(&store),
            subject: Some(&subject),
            ..VerifyOptions::new(true)
        };
        let stripped = verify_hybrid(None, None, &opts).expect("verify");
        assert!(!stripped.accepted && stripped.pin_required);
        assert_eq!(stripped.reason, Reason::NoContainer);
    }

    #[test]
    fn key_binding_round_trip_every_level() {
        for alg in LEVELS {
            let ed = fresh(SigAlg::Ed25519);
            let pq = fresh(alg);
            let binding =
                build_key_binding(ed.as_ref(), pq.as_ref(), Some("2026-12-06T00:00:00Z"), None)
                    .expect("build");
            assert_eq!(binding["hybrid"]["signatures"][0].get("pub"), None);
            let text = serde_json::to_string(&binding).expect("json");
            let reparsed = parse_json_strict(&text).expect("strict");
            let result =
                verify_key_binding(&reparsed, &KeyBindingOptions::default()).expect("verify");
            assert!(result.accepted, "{alg}: {result:?}");
            assert_eq!(result.key_source, Some(KeySource::Inline));

            let store = InMemoryBindingStore::new();
            let enrol = KeyBindingOptions {
                binding_store: Some(&store),
                pin_new: true,
                ..Default::default()
            };
            let first = verify_key_binding(&reparsed, &enrol).expect("verify");
            assert!(first.accepted && first.binding.is_some());
            let again = verify_key_binding(&reparsed, &enrol).expect("verify");
            assert!(again.accepted);
            assert_eq!(again.key_source, Some(KeySource::Pinned));

            // A binding of another key for the same subject is refused.
            let other =
                build_key_binding(ed.as_ref(), fresh(alg).as_ref(), None, None).expect("build");
            let refused = verify_key_binding(&other, &enrol).expect("verify");
            assert!(!refused.accepted);
            assert_eq!(refused.reason, Reason::BindingMismatch);
            assert_eq!(store.bindings().len(), 1);

            // A canonicalizer that fails is a rejection, not a panic.
            let failing = |_: &Value| -> Result<Vec<u8>, CanonicalizeError> {
                Err(CanonicalizeError::Failed("down".into()))
            };
            let failed = verify_key_binding(
                &reparsed,
                &KeyBindingOptions {
                    canonicalize: Some(&failing),
                    ..Default::default()
                },
            )
            .expect("verify");
            assert_eq!(failed.reason, Reason::CanonicalizerError);
        }
    }

    #[test]
    fn random_keys_and_signatures_verify_false() {
        let mut rng = Rng(7);
        for alg in LEVELS {
            let size = public_key_size(alg);
            for _ in 0..8 {
                let key: Vec<u8> = (0..size).map(|_| rng.next() as u8).collect();
                let verifier = verifier_for_key(alg, &key).expect("any bytes of the right length");
                for len in [signature_size(alg), signature_size(alg) - 1, 0, 64] {
                    let sig: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                    assert!(!verifier.verify(b"message", &sig));
                }
            }
            assert!(verifier_for_key(alg, &vec![0; size + 1]).is_err());
            // A real signature with bytes flipped anywhere fails.
            let signer = fresh(alg);
            let sig = signer.sign(b"m").expect("sign");
            let verifier = verifier_for_key(alg, &signer.public_key_bytes()).expect("verifier");
            assert!(verifier.verify(b"m", &sig));
            for _ in 0..32 {
                let mut bad = sig.clone();
                let i = rng.below(bad.len());
                bad[i] ^= 1 << rng.below(8);
                assert!(!verifier.verify(b"m", &bad));
            }
        }
        // Ed25519: random keys either are refused or verify random signatures as false.
        for _ in 0..64 {
            let key: Vec<u8> = (0..32).map(|_| rng.next() as u8).collect();
            if let Ok(v) = verifier_for_key(SigAlg::Ed25519, &key) {
                let sig: Vec<u8> = (0..64).map(|_| rng.next() as u8).collect();
                assert!(!v.verify(b"m", &sig));
            }
        }
    }

    #[test]
    fn mutated_objects_never_panic() {
        let pq = fresh(SigAlg::MlDsa44);
        let ed = fresh(SigAlg::Ed25519);
        let binding = build_key_binding(ed.as_ref(), pq.as_ref(), None, None).expect("build");
        let (object, _) = signed(&[pq.as_ref()], true);
        let texts = [
            serde_json::to_string(&binding).expect("json"),
            serde_json::to_string(&object["ext"]["pq"]).expect("json"),
        ];
        let mut rng = Rng(42);
        for round in 0..400 {
            let mut bytes = texts[round % 2].clone().into_bytes();
            for _ in 0..=rng.below(4) {
                let i = rng.below(bytes.len());
                match rng.below(3) {
                    0 => bytes[i] = bytes[i].wrapping_add(1 + rng.below(250) as u8),
                    1 => {
                        bytes.remove(i);
                    }
                    _ => bytes.insert(i, b"{}[],:\"0e"[rng.below(9)]),
                }
            }
            let Ok(value) = parse_json_strict(&bytes) else {
                continue;
            };
            if round % 2 == 0 {
                // A mutation can be harmless (whitespace, say); only "no panic, no error" is checked.
                verify_key_binding(&value, &KeyBindingOptions::default()).expect("no error");
            } else {
                for policy in [Policy::Auto, Policy::PqRequired] {
                    let opts = VerifyOptions {
                        policy,
                        ..VerifyOptions::new(true)
                    };
                    let r = verify_hybrid(Some(&value), Some(CanonicalSource::Bytes(b"x")), &opts)
                        .expect("no error");
                    assert_ne!(r.pq_status, PqStatus::Verified);
                }
            }
        }
    }

    #[test]
    fn interop_tampered_signature_fails() {
        let keys = interop::TestKeys::load(&interop::vectors_dir()).expect("keys");
        let document = interop::sign_document(&keys).expect("sign");
        let (lines, ok) = interop::verify_document(&keys, &document).expect("verify");
        assert!(ok, "{lines:?}");

        // Flip one byte of the ML-DSA signature of object 1, entry 0.
        let mut tampered = document.clone();
        let sig = tampered["objects"][1]["ext"]["pq"]["signatures"][0]["sig"]
            .as_str()
            .expect("sig")
            .to_string();
        let mut raw = base64_decode(&sig);
        raw[100] ^= 0x01;
        tampered["objects"][1]["ext"]["pq"]["signatures"][0]["sig"] =
            Value::from(base64_encode(&raw));
        let (lines, ok) = interop::verify_document(&keys, &tampered).expect("verify");
        assert!(!ok, "{lines:?}");

        // Flip one byte of the Ed25519 signature of object 0.
        let mut tampered = document.clone();
        let mut raw = base64_decode(tampered["objects"][0]["signature"].as_str().expect("sig"));
        raw[10] ^= 0x80;
        tampered["objects"][0]["signature"] = Value::from(base64_encode(&raw));
        assert!(
            !interop::verify_document(&keys, &tampered)
                .expect("verify")
                .1
        );

        // Flip one byte of the key binding's Ed25519 signature.
        let mut tampered = document;
        let mut raw = base64_decode(tampered["key_binding"]["signature"].as_str().expect("sig"));
        raw[0] ^= 0x01;
        tampered["key_binding"]["signature"] = Value::from(base64_encode(&raw));
        assert!(
            !interop::verify_document(&keys, &tampered)
                .expect("verify")
                .1
        );
    }

    fn base64_decode(text: &str) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .expect("base64")
    }

    fn base64_encode(data: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(data)
    }
}

// The interop CLI's logic, reused here; its `main` is the example's entry point
// and is not called from tests.
#[cfg(all(feature = "ed25519", feature = "pq"))]
#[allow(dead_code)] // the example's `main` is not called from tests
#[path = "../examples/interop.rs"]
mod interop;

/// With the ML-DSA backend compiled out: checks that need no cryptography
/// still run, an entry that could be checked reports `backend-unavailable`.
#[cfg(not(feature = "pq"))]
mod without_pq {
    use super::*;

    fn case(id: &str) -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/hybrid.json");
        let data = parse_json_strict(&std::fs::read(path).expect("read")).expect("json");
        data["cases"]
            .as_array()
            .and_then(|cases| cases.iter().find(|c| c["id"] == id).cloned())
            .expect("case")
    }

    #[test]
    fn signer_and_verifier_report_backend_not_installed() {
        for alg in [SigAlg::MlDsa44, SigAlg::MlDsa65, SigAlg::MlDsa87] {
            assert!(!backend_available(alg));
            assert!(matches!(
                load_signer(alg, &[0; 32]),
                Err(Error::BackendNotInstalled(_))
            ));
            assert!(matches!(
                verifier_for(alg, "z1"),
                Err(Error::BackendNotInstalled(_))
            ));
            assert!(matches!(
                generate_secret(alg),
                Err(Error::BackendNotInstalled(_))
            ));
        }
    }

    #[test]
    fn auto_accepts_not_checked_and_pq_required_rejects() {
        let input = case("auto-inline-verified")["input"].clone();
        let canonical = input["canonical"]
            .as_str()
            .expect("canonical")
            .as_bytes()
            .to_vec();
        for (policy, accepted) in [(Policy::Auto, true), (Policy::PqRequired, false)] {
            let opts = VerifyOptions {
                policy,
                trust_inline_pub: true,
                ..VerifyOptions::new(true)
            };
            let result = verify_hybrid(
                Some(&input["container"]),
                Some(CanonicalSource::Bytes(&canonical)),
                &opts,
            )
            .expect("verify");
            assert_eq!(result.accepted, accepted, "{policy}");
            assert_eq!(result.pq_status, PqStatus::NotChecked);
            assert_eq!(result.reason, Reason::BackendUnavailable);
            assert_eq!(result.entries[0].reason, Reason::BackendUnavailable);
        }
    }

    #[test]
    fn checks_without_cryptography_still_reject() {
        for id in [
            "auto-pub-kid-mismatch",
            "auto-signature-wrong-size",
            "auto-malformed-sig-url-safe",
            "auto-unknown-alg",
        ] {
            let c = case(id);
            let input = &c["input"];
            let canonical = input["canonical"].as_str().map(|t| t.as_bytes().to_vec());
            let opts = VerifyOptions::new(input["classical_ok"] == true);
            let result = verify_hybrid(
                Some(&input["container"]),
                canonical.as_deref().map(CanonicalSource::Bytes),
                &opts,
            )
            .expect("verify");
            assert!(!result.accepted, "{id}");
            assert_eq!(result.reason.as_str(), c["expected"]["reason"], "{id}");
        }
    }
}

/// With the Ed25519 backend compiled out a key binding cannot be accepted.
#[cfg(not(feature = "ed25519"))]
mod without_ed25519 {
    use super::*;

    #[test]
    fn key_binding_fails_closed() {
        assert!(matches!(
            load_signer(SigAlg::Ed25519, &[0; 32]),
            Err(Error::BackendNotInstalled(_))
        ));
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/key_binding.json");
        let data = parse_json_strict(&std::fs::read(path).expect("read")).expect("json");
        let valid = data["cases"]
            .as_array()
            .and_then(|cases| cases.iter().find(|c| c["id"] == "valid").cloned())
            .expect("case");
        let result = verify_key_binding(&valid["input"]["binding"], &KeyBindingOptions::default())
            .expect("verify");
        assert!(!result.accepted);
        assert!(!result.classical_ok);
    }
}

// ── RFC 8785 canonicalize: refusals the shared vectors cannot carry (SPEC §9.3)

#[test]
fn canonicalize_refusals_and_integers() {
    use serde_json::json;
    for v in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(sm_signing::canonical_number(v).is_err());
    }
    for bad in [
        json!(9007199254740993_i64),
        json!(-9007199254740993_i64),
        json!(18446744073709551615_u64),
    ] {
        assert!(sm_signing::canonicalize(&bad).is_err(), "{bad}");
    }
    let ok = [
        (json!(9007199254740992_i64), "9007199254740992"),
        (json!(1134689553888712700_i64), "1134689553888712700"),
        (
            json!({"b": 1.0, "a": "é\u{2028}\u{7f}"}),
            "{\"a\":\"é\u{2028}\u{7f}\",\"b\":1}",
        ),
    ];
    for (value, want) in ok {
        assert_eq!(sm_signing::canonicalize(&value).unwrap(), want.as_bytes());
    }
    let mut deep = json!([]);
    for _ in 1..sm_signing::MAX_JSON_DEPTH {
        deep = json!([deep]);
    }
    assert!(sm_signing::canonicalize(&deep).is_ok());
    assert!(sm_signing::canonicalize(&json!([deep])).is_err());
}

// ── DID resolution (SPEC §10), beyond the vectors ────────────────────────────

mod did_resolution {
    use sm_signing::did::MAX_VERIFICATION_METHODS;
    use sm_signing::*;
    use std::error::Error as _;

    const DID: &str = "did:web:issuer.example";
    const ED_A: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";

    fn ed_a() -> Vec<u8> {
        (0..32)
            .map(|i| u8::from_str_radix(&ED_A[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn document(note: &str) -> Vec<u8> {
        serde_json::json!({
            "id": DID,
            "verificationMethod": [{
                "id": format!("{DID}#key-1"), "type": "Multikey", "controller": DID,
                "publicKeyMultibase": multikey_encode(SigAlg::Ed25519, &ed_a()),
            }],
            "assertionMethod": ["#key-1"],
            "note": note,
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn resolves_a_served_document() {
        let body = document("");
        let fetch = |url: &str| -> Result<Vec<u8>, FetchError> {
            assert_eq!(url, "https://issuer.example/.well-known/did.json");
            Ok(body.clone())
        };
        let key = resolve_key(DID, Relationship::default(), Some(&fetch)).unwrap();
        assert_eq!(key.id, format!("{DID}#key-1"));
        assert_eq!(key.public_key, ed_a());
    }

    #[test]
    fn did_web_without_a_fetcher_is_refused() {
        let err = resolve_key(DID, Relationship::AssertionMethod, None).unwrap_err();
        assert_eq!(err.code, DidErrorCode::NoFetcher);
    }

    #[test]
    fn a_fetch_error_is_fetch_failed_and_kept_as_source() {
        let fetch = |_: &str| -> Result<Vec<u8>, FetchError> { Err("slow".into()) };
        let err = resolve_key(DID, Relationship::AssertionMethod, Some(&fetch)).unwrap_err();
        assert_eq!(err.code, DidErrorCode::FetchFailed);
        assert_eq!(err.source().unwrap().to_string(), "slow");
    }

    #[test]
    fn the_document_size_is_bounded() {
        let big = document(&"x".repeat(MAX_DID_DOCUMENT_BYTES));
        let fetch = |_: &str| -> Result<Vec<u8>, FetchError> { Ok(big.clone()) };
        let err = resolve_key(DID, Relationship::AssertionMethod, Some(&fetch)).unwrap_err();
        assert_eq!(err.code, DidErrorCode::InvalidDocument);
    }

    #[test]
    fn did_key_never_fetches() {
        let fetch = |_: &str| -> Result<Vec<u8>, FetchError> { panic!("fetched") };
        let did = did_key(SigAlg::Ed25519, &ed_a());
        let key = resolve_key(&did, Relationship::Authentication, Some(&fetch)).unwrap();
        assert_eq!(key.public_key, ed_a());
    }

    #[test]
    fn relationships_and_codes_have_their_spec_names() {
        for r in Relationship::ALL {
            assert_eq!(Relationship::parse(r.as_str()).unwrap(), r);
        }
        assert!(matches!(
            Relationship::parse("keyAgreement"),
            Err(Error::Usage(_))
        ));
        let names: Vec<&str> = DidErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(names.len(), 10);
        assert_eq!(names[0], "invalid-did");
        assert_eq!(MAX_VERIFICATION_METHODS, 16);
    }

    #[test]
    fn split_keeps_the_fragment_and_refuses_the_rest() {
        assert_eq!(
            split_did_url(&format!("{DID}#key-1")).unwrap(),
            (DID.to_string(), Some("key-1".to_string()))
        );
        for bad in [
            format!("{DID}#"),
            format!("{DID}/x"),
            "did:web:a.example #x".to_string(),
            format!("did:key:z{}", "a".repeat(MAX_DID_URL_CHARS)),
        ] {
            assert_eq!(
                split_did_url(&bad).unwrap_err().code,
                DidErrorCode::InvalidDid,
                "{bad}"
            );
        }
    }
}
