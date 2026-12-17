//! Cross-language interop CLI for the hybrid profile.
//!
//! ```text
//! cargo run --example interop -- sign <out.json>
//! cargo run --example interop -- verify <in.json>
//! ```
//!
//! Uses the FIXED, PUBLIC test keys of `vectors/keys.json` (directory from the
//! environment variable `SM_SIGNING_VECTORS`, default `../vectors` relative to
//! the crate). Never use these keys outside tests.
//!
//! `sign` writes three hybrid objects, signed by (a) `pq65_a`, (b) `pq44` and
//! `pq87`, (c) `pq65_a` without `pub`, each also signed with Ed25519 by `ed_a`,
//! plus a key binding of `ed_a` to `pq65_a`. Canonical bytes for both
//! signatures are `canonical_binding_bytes` of the object without `signature`
//! (for the ML-DSA step, with every `sig` absent).
//!
//! `verify` checks a document produced by any implementation: the Ed25519
//! signature of each object under `ed_a`, then `verify_hybrid` with policy
//! `pq-required` and a resolver holding every ML-DSA key of `keys.json`, then
//! `verify_key_binding`. One line per check. Exit status: 0 if every object is
//! accepted with `pq_status` verified and the binding is accepted; 1 if any
//! check fails; 2 for malformed input or usage.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{json, Map, Value};
use sm_signing::{
    build_key_binding, canonical_binding_bytes, complete_container, did_key, load_signer,
    parse_json_strict, prepare_container, verifier_for_key, verify_hybrid, verify_key_binding,
    CallbackError, CanonicalSource, KeyBindingOptions, KeyResolver, Policy, PqStatus, SigAlg,
    Signer, VerifyOptions,
};

/// The document format identifier.
pub const FORMAT: &str = "sm-signing-interop/1";
/// `issued_at` of the key binding.
pub const ISSUED_AT: &str = "2026-12-06T00:00:00Z";

/// A usage or input error (exit status 2).
#[derive(Debug)]
pub struct Malformed(pub String);

/// The test keys of `keys.json`.
pub struct TestKeys {
    entries: BTreeMap<String, (SigAlg, Vec<u8>, Vec<u8>)>, // name -> (alg, seed, public)
}

impl TestKeys {
    /// Read `keys.json` from `dir`.
    pub fn load(dir: &std::path::Path) -> Result<Self, Malformed> {
        let path = dir.join("keys.json");
        let bytes = std::fs::read(&path)
            .map_err(|e| Malformed(format!("cannot read {}: {e}", path.display())))?;
        let data = parse_json_strict(&bytes).map_err(|e| Malformed(format!("keys.json: {e}")))?;
        let keys = data["keys"]
            .as_object()
            .ok_or_else(|| Malformed("keys.json has no 'keys' object".into()))?;
        let mut entries = BTreeMap::new();
        for (name, key) in keys {
            let field = |member: &str| {
                key[member]
                    .as_str()
                    .ok_or_else(|| Malformed(format!("keys.json: {name}.{member} missing")))
            };
            let alg = SigAlg::parse(field("alg")?)
                .ok_or_else(|| Malformed(format!("keys.json: {name}.alg unknown")))?;
            let seed = unhex(field("seed_hex")?)?;
            let public = unhex(field("public_hex")?)?;
            entries.insert(name.clone(), (alg, seed, public));
        }
        Ok(Self { entries })
    }

    fn signer(&self, name: &str) -> Result<Box<dyn Signer>, Malformed> {
        let (alg, seed, _) = self
            .entries
            .get(name)
            .ok_or_else(|| Malformed(format!("keys.json has no key {name}")))?;
        load_signer(*alg, seed).map_err(|e| Malformed(format!("{name}: {e}")))
    }

    fn public(&self, name: &str) -> Result<Vec<u8>, Malformed> {
        self.entries
            .get(name)
            .map(|(_, _, public)| public.clone())
            .ok_or_else(|| Malformed(format!("keys.json has no key {name}")))
    }

    /// kid -> public key for every ML-DSA key.
    fn ml_dsa_table(&self) -> BTreeMap<String, Vec<u8>> {
        self.entries
            .values()
            .filter(|(alg, _, _)| alg.is_post_quantum())
            .map(|(_, _, public)| (sm_signing::key_id(public), public.clone()))
            .collect()
    }
}

fn unhex(text: &str) -> Result<Vec<u8>, Malformed> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(Malformed("bad hex".into()));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| Malformed("bad hex".into())))
        .collect()
}

fn b64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// The vectors directory: `SM_SIGNING_VECTORS`, or `../vectors` next to the crate.
pub fn vectors_dir() -> PathBuf {
    std::env::var_os("SM_SIGNING_VECTORS").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors"),
        PathBuf::from,
    )
}

fn signed_object(
    keys: &TestKeys,
    letter: &str,
    pq: &[&str],
    include_pub: bool,
) -> Result<Value, Malformed> {
    let fail = |e: sm_signing::Error| Malformed(e.to_string());
    let ed = keys.signer("ed_a")?;
    let signers: Vec<Box<dyn Signer>> = pq
        .iter()
        .map(|n| keys.signer(n))
        .collect::<Result<_, _>>()?;
    let refs: Vec<&dyn Signer> = signers.iter().map(|b| b.as_ref()).collect();
    let prepared = prepare_container(&refs, include_pub).map_err(fail)?;
    let mut object = json!({
        "issuer": did_key(SigAlg::Ed25519, &ed.public_key_bytes()),
        "note": format!("interop {letter} from rust"),
        "ext": {"pq": prepared.clone()},
    });
    let pq_input = canonical_binding_bytes(&object).map_err(fail)?;
    object["ext"]["pq"] = complete_container(&prepared, &refs, &pq_input).map_err(fail)?;
    let classical_input = canonical_binding_bytes(&object).map_err(fail)?;
    object["signature"] = Value::from(b64(&ed.sign(&classical_input).map_err(fail)?));
    Ok(object)
}

/// The document `sign` writes.
pub fn sign_document(keys: &TestKeys) -> Result<Value, Malformed> {
    let objects = vec![
        signed_object(keys, "a", &["pq65_a"], true)?,
        signed_object(keys, "b", &["pq44", "pq87"], true)?,
        signed_object(keys, "c", &["pq65_a"], false)?,
    ];
    let ed = keys.signer("ed_a")?;
    let pq = keys.signer("pq65_a")?;
    let binding = build_key_binding(ed.as_ref(), pq.as_ref(), Some(ISSUED_AT), None)
        .map_err(|e| Malformed(e.to_string()))?;
    Ok(json!({
        "format": FORMAT,
        "implementation": "rust",
        "objects": objects,
        "key_binding": binding,
    }))
}

/// Verify one object; returns the line to print and whether it passed.
fn verify_object(
    keys: &TestKeys,
    resolver: &KeyResolver<'_>,
    index: usize,
    object: &Value,
) -> Result<(String, bool), Malformed> {
    let label = object["note"].as_str().unwrap_or("?");
    let label: String = label.chars().take(60).collect();
    let Some(map) = object.as_object() else {
        return Ok((format!("object {index}: FAIL not a JSON object"), false));
    };
    let mut unsigned: Map<String, Value> = map.clone();
    let signature = unsigned.remove("signature");
    let unsigned = Value::Object(unsigned);

    // 1. Ed25519 by ed_a over canonical_binding_bytes(object minus "signature").
    let ed_key = keys.public("ed_a")?;
    let classical_ok = match (
        signature.as_ref().and_then(Value::as_str),
        canonical_binding_bytes(&unsigned),
    ) {
        (Some(sig_text), Ok(input)) => {
            use base64::Engine as _;
            let sig = base64::engine::general_purpose::STANDARD
                .decode(sig_text)
                .ok();
            let canonical = sig.as_ref().is_some_and(|s| b64(s) == sig_text);
            match (sig, canonical, verifier_for_key(SigAlg::Ed25519, &ed_key)) {
                (Some(sig), true, Ok(v)) => v.verify(&input, &sig),
                _ => false,
            }
        }
        _ => false,
    };

    // 2. The hybrid container under pq-required, with a resolver.
    let container = unsigned.get("ext").and_then(|e| e.get("pq"));
    let canonicalize = |stripped: &Value| -> Result<Vec<u8>, CallbackError> {
        let mut object = unsigned.clone();
        match object.get_mut("ext") {
            Some(ext @ Value::Object(_)) => ext["pq"] = stripped.clone(),
            _ => return Err("object has no 'ext' object".into()),
        }
        Ok(canonical_binding_bytes(&object)?)
    };
    let opts = VerifyOptions {
        policy: Policy::PqRequired,
        resolver: Some(resolver),
        ..VerifyOptions::new(classical_ok)
    };
    let result = verify_hybrid(
        container,
        Some(CanonicalSource::Function(&canonicalize)),
        &opts,
    )
    .map_err(|e| Malformed(e.to_string()))?;
    let ok = result.accepted && result.pq_status == PqStatus::Verified;
    let line = format!(
        "object {index} ({label}): {} classical={} accepted={} pq_status={} reason={} key_source={}",
        if ok { "ok" } else { "FAIL" },
        if classical_ok { "ok" } else { "failed" },
        result.accepted,
        result.pq_status,
        result.reason,
        result.key_source.map_or("none", |k| k.as_str()),
    );
    Ok((line, ok))
}

/// Verify a document; returns the lines to print and whether everything passed.
pub fn verify_document(
    keys: &TestKeys,
    document: &Value,
) -> Result<(Vec<String>, bool), Malformed> {
    if document["format"] != FORMAT {
        return Err(Malformed(format!("'format' is not {FORMAT:?}")));
    }
    let Some(objects) = document["objects"].as_array().filter(|o| !o.is_empty()) else {
        return Err(Malformed("'objects' is not a non-empty array".into()));
    };
    let Some(binding) = document.get("key_binding") else {
        return Err(Malformed("no 'key_binding'".into()));
    };
    let implementation: String = document["implementation"]
        .as_str()
        .unwrap_or("?")
        .chars()
        .take(40)
        .collect();
    let table = keys.ml_dsa_table();
    let resolver = |_: SigAlg, kid: &str| -> Result<Option<Vec<u8>>, CallbackError> {
        Ok(table.get(kid).cloned())
    };
    let mut lines = vec![format!("document from implementation {implementation:?}")];
    let mut all_ok = true;
    for (index, object) in objects.iter().enumerate() {
        let (line, ok) = verify_object(keys, &resolver, index, object)?;
        lines.push(line);
        all_ok &= ok;
    }
    let result = verify_key_binding(binding, &KeyBindingOptions::default())
        .map_err(|e| Malformed(e.to_string()))?;
    lines.push(format!(
        "key_binding: {} accepted={} pq_status={} reason={} key_source={}",
        if result.accepted { "ok" } else { "FAIL" },
        result.accepted,
        result.pq_status,
        result.reason,
        result.key_source.map_or("none", |k| k.as_str()),
    ));
    all_ok &= result.accepted;
    Ok((lines, all_ok))
}

fn run(args: &[String]) -> Result<bool, Malformed> {
    let (command, path) = match args {
        [command, path] => (command.as_str(), path),
        _ => return Err(Malformed("usage: interop (sign|verify) <file.json>".into())),
    };
    let keys = TestKeys::load(&vectors_dir())?;
    match command {
        "sign" => {
            let document = sign_document(&keys)?;
            let mut text =
                serde_json::to_string_pretty(&document).map_err(|e| Malformed(e.to_string()))?;
            text.push('\n');
            std::fs::write(path, text)
                .map_err(|e| Malformed(format!("cannot write {path}: {e}")))?;
            println!("wrote {path}");
            Ok(true)
        }
        "verify" => {
            let bytes =
                std::fs::read(path).map_err(|e| Malformed(format!("cannot read {path}: {e}")))?;
            let document =
                parse_json_strict(&bytes).map_err(|e| Malformed(format!("{path}: {e}")))?;
            let (lines, ok) = verify_document(&keys, &document)?;
            for line in lines {
                println!("{line}");
            }
            println!(
                "{}",
                if ok {
                    "all checks passed"
                } else {
                    "SOME CHECKS FAILED"
                }
            );
            Ok(ok)
        }
        _ => Err(Malformed("usage: interop (sign|verify) <file.json>".into())),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(Malformed(message)) => {
            eprintln!("error: {message}");
            std::process::exit(2);
        }
    }
}
