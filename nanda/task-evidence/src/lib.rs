//! Native expression of the bounded `nanda.task-evidence/1` receipt profile.
//!
//! Reuses the selected MIT-licensed ARP task-exchange rules and Test Towns
//! independent assessor. Cryptography and JCS are the existing sm-signing code.
//! No network, key enrollment, action dispatch or inference is performed.
#![forbid(unsafe_code)]

pub mod attestation;
pub mod bindings;
pub mod document;
mod exchange;
mod models;
pub mod native;
pub mod producer;
mod receipts;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Explicit version; native NANDA canonical JSON remains a separate contract.
pub const PROFILE: &str = "nanda.task-evidence/1";
/// Maximum bytes in each untrusted input before parsing.
pub const MAX_BYTES: usize = 1024 * 1024;
/// Portable integer bound of the selected criterion.
pub const MAX_INTEGER: i64 = (1_i64 << 53) - 1;
pub(crate) const DESCRIPTION: &[u8] =
    b"The result is the exact bounded integer sum specified by the task request.";
pub(crate) type Checked<T> = Result<T, &'static str>;

/// Independently held native task context, never inferred from an offered bundle.
#[derive(Clone, Debug, serde::Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    /// Native task identifier.
    pub task_id: String,
    /// Native conversation/context identifier.
    pub context_id: String,
    /// Requester's trusted receipt identity.
    pub requester_did: String,
    /// Provider's trusted receipt identity.
    pub provider_did: String,
    /// Digest of independently retained original request bytes.
    pub request_digest: String,
    /// Held signed-agreement link.
    pub agreement: String,
    /// Held selected-delivery link.
    pub delivery: String,
}

/// Scoped findings; validity and acceptance never grant execution permission.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Assessment {
    /// The selected application profile.
    pub format: &'static str,
    /// Selected receipt/exchange checks and artifact binding passed.
    pub evidence_verified: bool,
    /// Independently computed result matches this request.
    pub correct: bool,
    /// Recipient accepted the selected delivery and the criterion passes.
    pub accepted: bool,
    /// Recipient/exchange status, including supplied disputes.
    pub state: String,
    /// Offline verification cannot establish complete history.
    pub history_complete: &'static str,
    /// Offline verification cannot establish current authority.
    pub current_authority: &'static str,
    /// Always false: evidence is not platform permission.
    pub execution_authorized: bool,
    /// Explicit limit on checked revocation information.
    pub revocation_scope: &'static str,
    /// Stable, content-free refusal or verification code.
    pub reason: &'static str,
}

/// SHA-256 identifier for original artifact or canonical receipt bytes.
#[must_use]
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// The one independently evaluated criterion supported by this profile.
#[must_use]
pub fn criteria() -> Value {
    json!([{"id":"exact-sum", "description_digest":digest(DESCRIPTION),
        "verifier":"urn:nanda:exact-integer-sum", "verifier_version":"1", "required":true}])
}

/// Assess held bytes and context without fetching keys, grants or revocations.
///
/// `at=None` verifies claimed historical times. A supplied instant additionally
/// checks the selected decision/delivery's ±300-second freshness window.
/// Unsupported delegated/foreign/PQ profiles refuse instead of being silently
/// interpreted as the supported self-principal, classical task profile.
#[must_use]
pub fn assess(
    bundle_raw: &[u8],
    request_raw: &[u8],
    result_raw: &[u8],
    pins: &Pins,
    held_grants: &BTreeMap<String, Value>,
    revocations: &[Value],
    at: Option<DateTime<Utc>>,
) -> Assessment {
    let mut report = Assessment {
        format: PROFILE,
        evidence_verified: false,
        correct: false,
        accepted: false,
        state: "invalid".into(),
        history_complete: "unknown",
        current_authority: "unknown",
        execution_authorized: false,
        revocation_scope: "supplied-known-evidence",
        reason: "invalid_or_untrusted_evidence",
    };
    let checked = (|| {
        let expected = request(request_raw, pins)?;
        let result = parse(result_raw)?;
        let bundle = parse(bundle_raw)?;
        let (state, accepted) =
            exchange::verify(&bundle, result_raw, pins, held_grants, revocations, at)?;
        let correct = result.as_object().is_some_and(|obj| {
            obj.len() == 1
                && obj.get("sum").and_then(Value::as_i64) == Some(expected)
                && obj.get("sum").is_some_and(Value::is_i64)
        });
        Ok::<_, &'static str>((state, accepted, correct))
    })();
    match checked {
        Ok((state, accepted, correct)) => {
            report.evidence_verified = true;
            report.correct = correct;
            report.accepted = accepted && correct;
            report.state = state;
            report.reason = "verified";
        }
        Err(reason) => report.reason = reason,
    }
    report
}

pub(crate) fn need(condition: bool, reason: &'static str) -> Checked<()> {
    if condition { Ok(()) } else { Err(reason) }
}

pub(crate) fn parse(raw: &[u8]) -> Checked<Value> {
    need(!raw.is_empty() && raw.len() <= MAX_BYTES, "input_limit")?;
    let mut value = sm_signing::parse_json_strict(raw).map_err(|_| "malformed_json")?;
    normalize(&mut value, 0, &mut 0)?;
    need(
        serde_json::to_vec(&value)
            .map_err(|_| "malformed_json")?
            .len()
            <= MAX_BYTES,
        "input_limit",
    )?;
    Ok(value)
}

// sm-arp bounded_json.snapshot maps mathematically integral JSON floats to
// integers, refuses fractional values by default, and bounds depth/node count.
// This is profile parsing only: artifact digests still use the original bytes,
// and native NANDA JSON/signature semantics are untouched.
fn normalize(value: &mut Value, depth: usize, nodes: &mut usize) -> Checked<()> {
    *nodes += 1;
    need(depth <= 24 && *nodes <= 20_000, "json_limit")?;
    match value {
        Value::Array(values) => {
            for v in values {
                normalize(v, depth + 1, nodes)?;
            }
        }
        Value::Object(object) => {
            for v in object.values_mut() {
                normalize(v, depth + 1, nodes)?;
            }
        }
        Value::Number(number) => {
            let n = number.as_f64().ok_or("integer_required")?;
            need(
                n.is_finite() && n.fract() == 0.0 && n.abs() <= MAX_INTEGER as f64,
                "integer_required",
            )?;
            *number = serde_json::Number::from(n as i64);
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn string<'a>(v: &'a Value, key: &str) -> Checked<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or("missing_or_wrong_type")
}

pub(crate) fn strings(v: &Value, key: &str) -> Checked<Vec<String>> {
    let arr = v
        .get(key)
        .and_then(Value::as_array)
        .ok_or("missing_or_wrong_type")?;
    need(arr.len() <= 64, "collection_limit")?;
    arr.iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or("missing_or_wrong_type"))
        .collect()
}

pub(crate) fn keys(v: &Value, required: &[&str], optional: &[&str]) -> Checked<()> {
    let object = v.as_object().ok_or("object_required")?;
    need(
        required.iter().all(|k| object.contains_key(*k)),
        "missing_field",
    )?;
    need(
        object
            .keys()
            .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str())),
        "unsupported_field",
    )
}

pub(crate) fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

pub(crate) fn hash(s: &str) -> bool {
    s.len() == 71
        && s.starts_with("sha256:")
        && s.as_bytes()[7..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

pub(crate) struct RequestInfo {
    pub task_id: String,
    pub context_id: String,
    pub request_digest: String,
    pub expected_sum: i64,
}

pub(crate) fn request_info(raw: &[u8]) -> Checked<RequestInfo> {
    let v = parse(raw)?;
    keys(&v, &["format", "task_id", "context_id", "values"], &[])?;
    let task_id = string(&v, "task_id")?;
    let context_id = string(&v, "context_id")?;
    need(
        string(&v, "format")? == PROFILE
            && name(task_id)
            && !context_id.is_empty()
            && context_id.len() <= 256,
        "request_binding",
    )?;
    let values = v["values"].as_array().ok_or("integer_list_required")?;
    need(!values.is_empty() && values.len() <= 128, "input_limit")?;
    let mut sum = 0_i64;
    for v in values {
        let value = v
            .as_i64()
            .filter(|_| v.is_i64())
            .ok_or("integer_required")?;
        need(
            (-MAX_INTEGER..=MAX_INTEGER).contains(&value),
            "integer_limit",
        )?;
        sum = sum.checked_add(value).ok_or("integer_limit")?;
    }
    need((-MAX_INTEGER..=MAX_INTEGER).contains(&sum), "integer_limit")?;
    Ok(RequestInfo {
        task_id: task_id.into(),
        context_id: context_id.into(),
        request_digest: digest(raw),
        expected_sum: sum,
    })
}

fn request(raw: &[u8], pins: &Pins) -> Checked<i64> {
    let info = request_info(raw)?;
    need(
        info.task_id == pins.task_id
            && info.context_id == pins.context_id
            && info.request_digest == pins.request_digest,
        "request_binding",
    )?;
    need(
        pins.requester_did != pins.provider_did && hash(&pins.agreement) && hash(&pins.delivery),
        "context_binding",
    )?;
    Ok(info.expected_sum)
}
