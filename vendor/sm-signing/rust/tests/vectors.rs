//! Runs the shared, language-neutral vectors in `../vectors/` against this
//! crate, following `vectors/README.md` and the reference harness
//! `tests/test_shared_vectors.py` step by step.
//!
//! Every vector file is read with this crate's own `parse_json_strict`. Each
//! test runs every case of its file, collects every mismatch and fails listing
//! them all; it prints how many cases it ran.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde_json::Value;
use sm_signing::*;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors")
}

fn load(name: &str) -> Value {
    let path = vectors_dir().join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let data = parse_json_strict(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(data["format"], "sm-signing-vectors/1", "{name}");
    data
}

fn cases(name: &str) -> Vec<Value> {
    load(name)["cases"].as_array().cloned().unwrap_or_default()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("member {key} is not a string in {v}"))
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// JSON equality where numbers compare by value as f64 (vectors/README.md).
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| json_eq(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| json_eq(v, w)))
        }
        _ => a == b,
    }
}

/// Run `check` on every case; fail with every mismatch, by case id.
fn run_all(name: &str, check: impl Fn(&Value) -> Result<(), String>) -> usize {
    let all = cases(name);
    let mut failures = Vec::new();
    for case in &all {
        let id = s(case, "id");
        if let Err(why) = check(case) {
            failures.push(format!("{id}: {why}"));
        }
    }
    println!(
        "{name}: {} of {} cases passed",
        all.len() - failures.len(),
        all.len()
    );
    assert!(failures.is_empty(), "{name}:\n{}", failures.join("\n"));
    all.len()
}

fn ensure(cond: bool, why: impl FnOnce() -> String) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(why())
    }
}

#[cfg(feature = "pq")]
fn keys() -> std::collections::BTreeMap<String, Value> {
    load("keys.json")["keys"]
        .as_object()
        .map(|m| m.clone().into_iter().collect())
        .unwrap_or_default()
}

// ── keys ─────────────────────────────────────────────────────────────────────

#[cfg(all(feature = "ed25519", feature = "pq"))]
#[test]
fn keys_derive_from_seeds() {
    let keys = keys();
    assert_eq!(keys.len(), 7);
    let mut failures = Vec::new();
    for (name, key) in &keys {
        let alg = SigAlg::parse(s(key, "alg")).expect("alg");
        let signer = load_signer(alg, &unhex(s(key, "seed_hex"))).expect("signer");
        let public = signer.public_key_bytes();
        let mut ok = hex(&public) == s(key, "public_hex")
            && multikey_encode(alg, &public) == s(key, "multikey")
            && key_id(&public) == s(key, "kid");
        if alg == SigAlg::Ed25519 {
            ok &= did_key(alg, &public) == s(key, "did_key");
        }
        if !ok {
            failures.push(name.clone());
        }
    }
    println!(
        "keys.json: {} of {} keys passed",
        keys.len() - failures.len(),
        keys.len()
    );
    assert!(failures.is_empty(), "{failures:?}");
}

// ── multicodec ───────────────────────────────────────────────────────────────

#[test]
fn multicodec() {
    run_all("multicodec.json", |case| match s(case, "op") {
        "encode" => {
            let alg = SigAlg::parse(s(case, "alg")).ok_or("alg")?;
            let public = unhex(s(case, "public_hex"));
            ensure(multikey_encode(alg, &public) == s(case, "multikey"), || {
                "multikey".into()
            })?;
            ensure(did_key(alg, &public) == s(case, "did_key"), || {
                "did_key".into()
            })?;
            let back = multikey_decode(s(case, "multikey")).map_err(|e| e.to_string())?;
            ensure(back == (alg, public.clone()), || "multikey_decode".into())?;
            let back = parse_did_key(s(case, "did_key")).map_err(|e| e.to_string())?;
            ensure(back == (alg, public), || "parse_did_key".into())
        }
        "base58" => {
            let data = unhex(s(case, "hex"));
            ensure(base58btc_encode(&data) == s(case, "base58"), || {
                "encode".into()
            })?;
            let back = base58btc_decode(s(case, "base58")).map_err(|e| e.to_string())?;
            ensure(hex(&back) == s(case, "hex"), || "decode".into())
        }
        op => {
            // Every `input` in the file is a string; a non-string input cannot
            // be passed to these functions in Rust at all.
            let input = case["input"].as_str().ok_or("input is not a string")?;
            let result = match op {
                "parse_did_key" => parse_did_key(input).map(|_| ()),
                "parse_multikey" => multikey_decode(input).map(|_| ()),
                "base58_decode" => base58btc_decode(input).map(|_| ()),
                _ => return Err(format!("unknown op {op}")),
            };
            match result {
                Ok(()) => Err("accepted".into()),
                Err(e) => ensure(e.vector_kind() == s(case, "error"), || {
                    format!("error kind {} ({e})", e.vector_kind())
                }),
            }
        }
    });
}

// ── Ed25519 ──────────────────────────────────────────────────────────────────

#[cfg(feature = "ed25519")]
#[test]
fn ed25519() {
    run_all("ed25519.json", |case| {
        if s(case, "op") == "keygen" {
            let signer = load_signer(SigAlg::Ed25519, &unhex(s(case, "seed_hex")))
                .map_err(|e| e.to_string())?;
            return ensure(
                hex(&signer.public_key_bytes()) == s(case, "public_hex"),
                || "public key".into(),
            );
        }
        let public = unhex(s(case, "public_hex"));
        let verifier = match verifier_for(SigAlg::Ed25519, &multibase_b58btc(&public)) {
            Err(Error::Invalid(_)) => {
                return ensure(case["expected"] == "key-rejected", || "key rejected".into())
            }
            Err(e) => return Err(format!("unexpected error {e}")),
            Ok(v) => v,
        };
        let got = verifier.verify(
            &unhex(s(case, "message_hex")),
            &unhex(s(case, "signature_hex")),
        );
        ensure(case["expected"] == Value::Bool(got), || {
            format!("got {got}")
        })
    });
}

// ── ML-DSA ───────────────────────────────────────────────────────────────────

#[cfg(feature = "pq")]
#[test]
fn ml_dsa() {
    use base64::Engine as _;
    let keys = keys();
    run_all("ml_dsa.json", |case| {
        let alg = SigAlg::parse(s(case, "alg")).ok_or("alg")?;
        let key = &keys[s(case, "key")];
        if s(case, "op") == "keygen" {
            let signer =
                load_signer(alg, &unhex(s(case, "seed_hex"))).map_err(|e| e.to_string())?;
            let public = signer.public_key_bytes();
            let digest = key_id(&public);
            ensure(
                digest.strip_prefix("sha256:") == Some(s(case, "public_sha256")),
                || "public_sha256".into(),
            )?;
            return ensure(hex(&public) == s(key, "public_hex"), || "public_hex".into());
        }
        let verifier = verifier_for(alg, &multibase_b58btc(&unhex(s(key, "public_hex"))))
            .map_err(|e| e.to_string())?;
        let sig = base64::engine::general_purpose::STANDARD
            .decode(s(case, "signature_b64"))
            .map_err(|e| e.to_string())?;
        let got = verifier.verify(&unhex(s(case, "message_hex")), &sig);
        ensure(case["expected"] == Value::Bool(got), || {
            format!("got {got}")
        })
    });
}

// ── strict JSON ──────────────────────────────────────────────────────────────

#[test]
fn strict_json() {
    run_all("strict_json.json", |case| {
        let bytes = match case.get("text") {
            Some(text) => text.as_str().ok_or("text")?.as_bytes().to_vec(),
            None => unhex(s(case, "bytes_hex")),
        };
        let result = parse_json_strict(&bytes);
        if case["ok"] == true {
            let value = result.map_err(|e| e.to_string())?;
            match case.get("value") {
                Some(expected) => ensure(json_eq(&value, expected), || format!("value {value}")),
                None => Ok(()),
            }
        } else {
            ensure(result.is_err(), || "accepted".into())
        }
    });
}

// ── canonical_binding_bytes ──────────────────────────────────────────────────

#[test]
fn canonical_binding_bytes_vectors() {
    run_all("canonical_binding_bytes.json", |case| {
        let result = canonical_binding_bytes(&case["input"]);
        match &case["canonical"] {
            Value::Null => ensure(result.is_err(), || "accepted".into()),
            expected => {
                let got = result.map_err(|e| e.to_string())?;
                ensure(
                    Some(got.as_slice()) == expected.as_str().map(str::as_bytes),
                    || format!("got {}", String::from_utf8_lossy(&got)),
                )
            }
        }
    });
}

// ── RFC 8785 canonicalize ────────────────────────────────────────────────────

#[test]
fn jcs_vectors() {
    run_all("jcs.json", |case| {
        let value = parse_json_strict(s(case, "input_json")).map_err(|e| e.to_string())?;
        let got = canonicalize(&value).map_err(|e| e.to_string())?;
        let expected = s(case, "canonical_hex");
        let got_hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
        ensure(got_hex == expected, || {
            format!("got {}", String::from_utf8_lossy(&got))
        })
    });
}

#[test]
fn did_vectors() {
    run_all("did.json", |case| {
        if case["op"] == "web-url" {
            let got = did_web_url(s(case, "did"));
            return match (&case["url"], got) {
                (Value::Null, Err(e)) if e.code == DidErrorCode::InvalidDid => Ok(()),
                (Value::String(url), Ok(got)) if *url == got => Ok(()),
                (_, got) => Err(format!("got {got:?}")),
            };
        }
        let relationship =
            Relationship::parse(s(case, "relationship")).map_err(|e| e.to_string())?;
        let served = case
            .get("document_json")
            .and_then(Value::as_str)
            .map(str::to_string);
        let want = case.get("url").and_then(Value::as_str).map(str::to_string);
        let fetch = move |url: &str| -> Result<Vec<u8>, FetchError> {
            if Some(url) != want.as_deref() {
                return Err(format!("fetched {url}").into());
            }
            Ok(served.clone().unwrap_or_default().into_bytes())
        };
        let fetcher: Option<Fetcher<'_>> = if case.get("document_json").is_some() {
            Some(&fetch)
        } else {
            None
        };
        let expected = &case["expected"];
        match (
            resolve_key(s(case, "did_url"), relationship, fetcher),
            expected.get("error"),
        ) {
            (Err(e), Some(code)) => ensure(code == e.code.as_str(), || format!("got {e}")),
            (Ok(key), None) => {
                let public_key_hex: String =
                    key.public_key.iter().map(|b| format!("{b:02x}")).collect();
                let got = serde_json::json!({
                    "id": key.id,
                    "controller": key.controller,
                    "alg": key.alg.to_string(),
                    "public_key_hex": public_key_hex,
                });
                ensure(&got == expected, || format!("got {got}"))
            }
            (got, _) => Err(format!("got {got:?}")),
        }
    });
}

// ── hybrid and key binding ───────────────────────────────────────────────────

#[cfg(all(feature = "ed25519", feature = "pq"))]
fn store_from(pins: &Value) -> Option<InMemoryBindingStore> {
    let pins = pins.as_array()?;
    let store = InMemoryBindingStore::with_clock(Box::new(|| 0.0));
    for pin in pins {
        let alg = SigAlg::parse(s(pin, "alg")).expect("pin alg");
        store
            .pin(s(pin, "subject"), alg, s(pin, "kid"), pin["pub"].as_str())
            .expect("pin");
    }
    Some(store)
}

#[cfg(all(feature = "ed25519", feature = "pq"))]
fn opt_str(v: Option<impl std::fmt::Display>) -> Value {
    v.map_or(Value::Null, |x| Value::from(x.to_string()))
}

#[cfg(all(feature = "ed25519", feature = "pq"))]
fn binding_json(b: &PinnedBinding) -> Value {
    serde_json::json!({
        "subject": b.subject,
        "alg": b.alg.as_str(),
        "kid": b.kid,
        "pub": b.pub_multikey,
    })
}

#[cfg(all(feature = "ed25519", feature = "pq"))]
fn observed(result: &HybridResult, store: Option<&InMemoryBindingStore>) -> Value {
    let mut out = serde_json::json!({
        "accepted": result.accepted,
        "policy": result.policy.as_str(),
        "classical_ok": result.classical_ok,
        "pq_present": result.pq_present,
        "pq_status": result.pq_status.as_str(),
        "reason": result.reason.as_str(),
        "key_source": opt_str(result.key_source),
        "pin_required": result.pin_required,
        "entries": result.entries.iter().map(|e| serde_json::json!({
            "alg": e.alg,
            "kid": e.kid,
            "status": e.status.as_str(),
            "reason": e.reason.as_str(),
            "key_source": opt_str(e.key_source),
        })).collect::<Vec<_>>(),
        "binding": result.binding.as_ref().map_or(Value::Null, binding_json),
    });
    if let Some(store) = store {
        // bindings() is sorted by subject.
        out["store_after"] = Value::Array(store.bindings().iter().map(binding_json).collect());
    }
    out
}

#[cfg(all(feature = "ed25519", feature = "pq"))]
fn compare(got: &Value, expected: &Value) -> Result<(), String> {
    let (Some(got_map), Some(expected_map)) = (got.as_object(), expected.as_object()) else {
        return Err("not objects".into());
    };
    let keys: BTreeSet<&String> = got_map.keys().chain(expected_map.keys()).collect();
    let mut diffs = Vec::new();
    for key in keys {
        let (g, e) = (got_map.get(key), expected_map.get(key));
        if !matches!((g, e), (Some(g), Some(e)) if json_eq(g, e)) {
            diffs.push(format!(
                "{key}: got {} expected {}",
                g.map_or("<absent>".into(), short),
                e.map_or("<absent>".into(), short)
            ));
        }
    }
    ensure(diffs.is_empty(), || diffs.join("; "))
}

#[cfg(all(feature = "ed25519", feature = "pq"))]
fn short(v: &Value) -> String {
    let text = v.to_string();
    if text.len() > 300 {
        format!("{}...", &text[..300])
    } else {
        text
    }
}

#[cfg(all(feature = "ed25519", feature = "pq"))]
#[test]
fn hybrid() {
    run_all("hybrid.json", |case| {
        let given = &case["input"];
        let store = store_from(&given["store"]);
        let canonical = given["canonical"].as_str().map(|t| t.as_bytes().to_vec());
        let raising =
            |_: &Value| -> Result<Vec<u8>, CallbackError> { Err("cannot canonicalize".into()) };
        let source = if given["canonicalizer_raises"] == true {
            Some(CanonicalSource::Function(&raising))
        } else {
            canonical.as_deref().map(CanonicalSource::Bytes)
        };
        let table: std::collections::BTreeMap<String, Vec<u8>> = given["resolver"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(kid, mk)| {
                        let key = multikey_decode(mk.as_str().expect("multikey"))
                            .expect("decode")
                            .1;
                        (kid.clone(), key)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let lookup = |_: SigAlg, kid: &str| -> Result<Option<Vec<u8>>, CallbackError> {
            Ok(table.get(kid).cloned())
        };
        let raises = |_: SigAlg, _: &str| -> Result<Option<Vec<u8>>, CallbackError> {
            Err("resolver unavailable".into())
        };
        let resolver: Option<&KeyResolver<'_>> = if given["resolver_raises"] == true {
            Some(&raises)
        } else if given["resolver"].is_null() {
            None
        } else {
            Some(&lookup)
        };
        let policy = Policy::parse(s(given, "policy")).map_err(|e| e.to_string())?;
        let opts = VerifyOptions {
            classical_ok: given["classical_ok"] == true,
            policy,
            resolver,
            binding_store: store.as_ref().map(|st| st as &dyn BindingStore),
            subject: given["subject"].as_str(),
            trust_inline_pub: given["trust_inline_pub"] == true,
            pin_new: given["pin_new"] == true,
        };
        let container = given["container"].clone();
        let result = verify_hybrid(Some(&container), source, &opts).map_err(|e| e.to_string())?;
        compare(&observed(&result, store.as_ref()), &case["expected"])
    });
}

#[cfg(all(feature = "ed25519", feature = "pq"))]
#[test]
fn key_binding() {
    run_all("key_binding.json", |case| {
        let given = &case["input"];
        let store = store_from(&given["store"]);
        let opts = KeyBindingOptions {
            canonicalize: None,
            binding_store: store.as_ref().map(|st| st as &dyn BindingStore),
            pin_new: given["pin_new"] == true,
        };
        let binding = given["binding"].clone();
        let result = verify_key_binding(&binding, &opts).map_err(|e| e.to_string())?;
        compare(&observed(&result, store.as_ref()), &case["expected"])
    });
}

#[test]
fn every_vector_file_is_covered() {
    let covered: BTreeSet<&str> = [
        "keys.json",
        "multicodec.json",
        "ed25519.json",
        "ml_dsa.json",
        "strict_json.json",
        "jcs.json",
        "did.json",
        "canonical_binding_bytes.json",
        "hybrid.json",
        "key_binding.json",
    ]
    .into_iter()
    .collect();
    let on_disk: BTreeSet<String> = std::fs::read_dir(vectors_dir())
        .expect("vectors dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json") && n != "ed25519_speccheck_cases.json")
        .collect();
    let on_disk: BTreeSet<&str> = on_disk.iter().map(String::as_str).collect();
    assert_eq!(on_disk, covered);
}

#[test]
fn vector_files_are_plain_ascii_strict_json() {
    for entry in std::fs::read_dir(vectors_dir()).expect("vectors dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read(&path).expect("read");
        assert!(raw.is_ascii(), "{}", path.display());
        assert!(parse_json_strict(&raw).is_ok(), "{}", path.display());
    }
}
