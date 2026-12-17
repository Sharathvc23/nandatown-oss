//! sm-aae classical eight-field envelopes, preserving Python ASCII JSON bytes.
//! This is NOT JCS: AAE and ACT provider signatures have different encodings.

use chrono::{Datelike, SecondsFormat, Utc};
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, verifier_for_key};

use crate::{MAX_INTEGER, Result, digest, hash, label, need};

/// Python sorted compact ensure_ascii=True JSON for this bounded integer
/// profile. Float support is deliberately not inferred from another serializer.
pub fn ascii_json(v: &Value) -> Result<Vec<u8>> {
    fn write(v: &Value, s: &mut String, depth: usize) -> Result<()> {
        need(depth <= 24, "evidence_depth")?;
        match v {
            Value::Null => s.push_str("null"),
            Value::Bool(b) => s.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                let bounded = n.as_u64().is_some_and(|v| v <= MAX_INTEGER)
                    || n.as_i64().is_some_and(|v| v.unsigned_abs() <= MAX_INTEGER);
                need(bounded, "evidence_integer")?;
                s.push_str(&n.to_string());
            }
            Value::String(text) => {
                let raw = serde_json::to_string(text).map_err(|_| "evidence_json")?;
                for c in raw.chars() {
                    if c as u32 >= 127 {
                        use std::fmt::Write;
                        for unit in c.encode_utf16(&mut [0; 2]) {
                            write!(s, "\\u{unit:04x}").map_err(|_| "evidence_json")?;
                        }
                    } else {
                        s.push(c);
                    }
                }
            }
            Value::Array(a) => {
                s.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i != 0 {
                        s.push(',');
                    }
                    write(v, s, depth + 1)?;
                }
                s.push(']');
            }
            Value::Object(o) => {
                s.push('{');
                let mut keys: Vec<_> = o.keys().collect();
                keys.sort();
                for (i, key) in keys.iter().enumerate() {
                    if i != 0 {
                        s.push(',');
                    }
                    write(&Value::String((*key).clone()), s, depth + 1)?;
                    s.push(':');
                    write(&o[*key], s, depth + 1)?;
                }
                s.push('}');
            }
        }
        need(s.len() <= crate::MAX_BYTES, "evidence_limit")
    }
    let mut s = String::new();
    write(v, &mut s, 0)?;
    Ok(s.into_bytes())
}

pub struct Statement<'a> {
    pub actor: &'a str,
    pub operation: &'a str,
    pub params: Value,
    pub policy: &'a str,
    pub outcome: &'a str,
    pub previous: Option<&'a str>,
    pub at: i64,
}

pub fn issue(signer: &dyn Signer, statement: Statement<'_>) -> Result<Value> {
    let Statement {
        actor,
        operation,
        params,
        policy,
        outcome,
        previous,
        at,
    } = statement;
    need(
        label(actor) && label(operation) && label(policy),
        "evidence_binding",
    )?;
    need(
        matches!(outcome, "authorized" | "denied" | "conditional"),
        "evidence_outcome",
    )?;
    need(previous.is_none_or(hash), "evidence_previous")?;
    need(params.is_object(), "evidence_params")?;
    need(
        params.get("stellarminds.ai.hybrid_signatures").is_none(),
        "unsupported_hybrid",
    )?;
    let issued = chrono::DateTime::<Utc>::from_timestamp(at, 0).ok_or("evidence_time")?;
    need((1..=9999).contains(&issued.year()), "evidence_time")?;
    let issued = issued.to_rfc3339_opts(SecondsFormat::Secs, true);
    let public = signer.public_key_bytes();
    verifier_for_key(SigAlg::Ed25519, &public).map_err(|_| "evidence_key")?;
    let mut body = json!({"agent_id":actor,"action":{"verb":"act.claim","resource":operation,"params":params},
        "policy_id":policy,"outcome":outcome,"prev_hash":previous,"issued_at":issued,"pubkey":hex::encode(&public)});
    let bytes = ascii_json(&body)?;
    let sig = signer.sign(&bytes).map_err(|_| "evidence_signature")?;
    need(
        verifier_for_key(SigAlg::Ed25519, &public)
            .map_err(|_| "evidence_key")?
            .verify(&bytes, &sig),
        "evidence_signature",
    )?;
    body["sig"] = json!(hex::encode(sig));
    Ok(body)
}

pub fn verify(v: &Value, public: &[u8], actor: &str, previous: Option<&str>) -> Result<String> {
    let mut body = v.as_object().ok_or("evidence_shape")?.clone();
    let fields = [
        "agent_id",
        "action",
        "policy_id",
        "outcome",
        "prev_hash",
        "issued_at",
        "pubkey",
        "sig",
    ];
    need(
        body.len() == fields.len() && fields.iter().all(|k| body.contains_key(*k)),
        "evidence_shape",
    )?;
    need(
        v["agent_id"] == actor
            && v["pubkey"] == hex::encode(public)
            && v["prev_hash"] == json!(previous),
        "evidence_binding",
    )?;
    need(
        v["action"].as_object().is_some_and(|o| {
            o.len() == 3
                && ["verb", "resource", "params"]
                    .iter()
                    .all(|k| o.contains_key(*k))
        }) && v["action"]["verb"] == "act.claim"
            && v["action"]["params"].is_object(),
        "evidence_shape",
    )?;
    need(
        v["policy_id"].as_str().is_some_and(label)
            && v["action"]["resource"].as_str().is_some_and(label)
            && v["outcome"]
                .as_str()
                .is_some_and(|s| matches!(s, "authorized" | "denied" | "conditional")),
        "evidence_shape",
    )?;
    let at = v["issued_at"].as_str().ok_or("evidence_time")?;
    let time = chrono::DateTime::parse_from_rfc3339(at).map_err(|_| "evidence_time")?;
    need((1..=9999).contains(&time.year()), "evidence_time")?;
    need(
        v["action"]["params"]
            .get("stellarminds.ai.hybrid_signatures")
            .is_none(),
        "unsupported_hybrid",
    )?;
    let sig = body
        .remove("sig")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or("evidence_signature")?;
    let raw = hex::decode(&sig).map_err(|_| "evidence_signature")?;
    need(
        raw.len() == 64 && hex::encode(&raw) == sig,
        "evidence_signature",
    )?;
    let verifier = verifier_for_key(SigAlg::Ed25519, public).map_err(|_| "evidence_key")?;
    need(
        verifier.verify(&ascii_json(&Value::Object(body))?, &raw),
        "evidence_signature",
    )?;
    Ok(digest(&ascii_json(v)?))
}

/// Check a complete historical segment against independently retained anchor,
/// length and key. A valid segment does not establish current permissions.
pub fn verify_chain(
    envelopes: &[Value],
    public: &[u8],
    actor: &str,
    expected_count: usize,
    expected_head: Option<&str>,
) -> Result<()> {
    need(
        label(actor)
            && expected_count <= crate::state::MAX_DECISIONS
            && envelopes.len() == expected_count
            && expected_head.is_none_or(hash),
        "evidence_chain_anchor",
    )?;
    verifier_for_key(SigAlg::Ed25519, public).map_err(|_| "evidence_key")?;
    let mut previous = None;
    for envelope in envelopes {
        previous = Some(verify(envelope, public, actor, previous.as_deref())?);
    }
    need(previous.as_deref() == expected_head, "evidence_chain_head")
}
