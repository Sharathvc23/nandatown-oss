//! A hybrid-signed object, end to end: Ed25519 + ML-DSA-65 on one JSON object,
//! verified under each policy, then a key binding enrolled into a binding store.
//!
//! ```text
//! cargo run --example hybrid
//! ```

use serde_json::{json, Value};
use sm_signing::{
    build_key_binding, canonical_binding_bytes, complete_container, did_key, generate_secret,
    key_id, load_signer, prepare_container, verifier_for_key, verify_hybrid, verify_key_binding,
    CallbackError, CanonicalSource, Error, InMemoryBindingStore, KeyBindingOptions, Policy, SigAlg,
    Signer, VerifyOptions,
};

fn main() -> Result<(), Error> {
    // Keys. Identities stay Ed25519 did:key values.
    let ed = load_signer(SigAlg::Ed25519, &generate_secret(SigAlg::Ed25519)?)?;
    let pq = load_signer(SigAlg::MlDsa65, &generate_secret(SigAlg::MlDsa65)?)?;
    let issuer = did_key(SigAlg::Ed25519, &ed.public_key_bytes());

    // 1. The object with the container embedded, entries without `sig`.
    let signers: [&dyn Signer; 1] = [pq.as_ref()];
    let prepared = prepare_container(&signers, true)?;
    let mut object = json!({"issuer": issuer, "claim": "hello", "ext": {"pq": prepared.clone()}});
    // 2-3. The ML-DSA signature over the domain prefix + canonical bytes.
    let pq_input = canonical_binding_bytes(&object)?;
    object["ext"]["pq"] = complete_container(&prepared, &signers, &pq_input)?;
    // 4. The classical signature, now covering the whole container.
    let classical_input = canonical_binding_bytes(&object)?;
    object["signature"] = Value::from(base64_encode(&ed.sign(&classical_input)?));
    println!("signed object: {} bytes of JSON", object.to_string().len());

    // Verification: the classical signature first, as the object always had.
    let mut unsigned = object.clone();
    let signature = unsigned
        .as_object_mut()
        .and_then(|m| m.remove("signature"))
        .and_then(|s| s.as_str().map(base64_decode))
        .unwrap_or_default();
    let classical_ok = verifier_for_key(SigAlg::Ed25519, &ed.public_key_bytes())?
        .verify(&canonical_binding_bytes(&unsigned)?, &signature);
    let canonicalize = |stripped: &Value| -> Result<Vec<u8>, CallbackError> {
        let mut o = unsigned.clone();
        o["ext"]["pq"] = stripped.clone();
        Ok(canonical_binding_bytes(&o)?)
    };
    let container = unsigned["ext"]["pq"].clone();

    // `auto`: the in-object `pub` is enough, and is reported as `inline`.
    let auto = verify_hybrid(
        Some(&container),
        Some(CanonicalSource::Function(&canonicalize)),
        &VerifyOptions::new(classical_ok),
    )?;
    println!(
        "auto:        accepted={} pq_status={} key_source={:?}",
        auto.accepted, auto.pq_status, auto.key_source
    );

    // `pq-required` without a trusted key source rejects: the key is only inline.
    let strict = VerifyOptions {
        policy: Policy::PqRequired,
        ..VerifyOptions::new(classical_ok)
    };
    let untrusted = verify_hybrid(
        Some(&container),
        Some(CanonicalSource::Function(&canonicalize)),
        &strict,
    )?;
    println!(
        "pq-required: accepted={} reason={} (no resolver, no pin)",
        untrusted.accepted, untrusted.reason
    );

    // With a resolver that knows the key, `pq-required` accepts.
    let known = (key_id(&pq.public_key_bytes()), pq.public_key_bytes());
    let resolver = |_: SigAlg, kid: &str| -> Result<Option<Vec<u8>>, CallbackError> {
        Ok((kid == known.0).then(|| known.1.clone()))
    };
    let trusted = verify_hybrid(
        Some(&container),
        Some(CanonicalSource::Function(&canonicalize)),
        &VerifyOptions {
            resolver: Some(&resolver),
            ..strict
        },
    )?;
    println!(
        "pq-required: accepted={} key_source={:?} (resolver)",
        trusted.accepted, trusted.key_source
    );

    // A key binding, enrolled into a binding store.
    let binding = build_key_binding(ed.as_ref(), pq.as_ref(), None, None)?;
    let store = InMemoryBindingStore::new();
    let enrolled = verify_key_binding(
        &binding,
        &KeyBindingOptions {
            binding_store: Some(&store),
            pin_new: true,
            ..Default::default()
        },
    )?;
    println!(
        "key binding: accepted={} pinned={}",
        enrolled.accepted,
        enrolled.binding.is_some()
    );

    // Now the subject is pinned, so `auto` with the store requires that key.
    let pinned = verify_hybrid(
        Some(&container),
        Some(CanonicalSource::Function(&canonicalize)),
        &VerifyOptions {
            binding_store: Some(&store),
            subject: Some(&issuer),
            ..VerifyOptions::new(classical_ok)
        },
    )?;
    println!(
        "auto+pin:    accepted={} key_source={:?} pin_required={}",
        pinned.accepted, pinned.key_source, pinned.pin_required
    );

    // Without the container, the pin rejects the object (downgrade closed).
    let stripped = verify_hybrid(
        None,
        None,
        &VerifyOptions {
            binding_store: Some(&store),
            subject: Some(&issuer),
            ..VerifyOptions::new(classical_ok)
        },
    )?;
    println!(
        "auto+pin, container removed: accepted={} reason={}",
        stripped.accepted, stripped.reason
    );

    assert!(auto.accepted && !untrusted.accepted && trusted.accepted);
    assert!(enrolled.accepted && pinned.accepted && !stripped.accepted);
    Ok(())
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap_or_default()
}
