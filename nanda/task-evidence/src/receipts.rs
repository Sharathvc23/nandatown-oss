//! Selected ARP classical/self-principal receipt rules, preserving original JCS.

use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sm_signing::{SigAlg, parse_did_key, verifier_for_key};
use uuid::Uuid;

use crate::{Checked, digest, hash, keys, need, string, strings};

pub(crate) fn canonical(receipt: &Value, signature: bool) -> Checked<Vec<u8>> {
    let mut body = receipt
        .as_object()
        .ok_or("receipt_object_required")?
        .clone();
    if !signature {
        body.remove("signature");
    }
    if let Some(evidence) = body.get_mut("evidence").and_then(Value::as_object_mut) {
        evidence.remove("witness_signatures");
        if evidence.is_empty() {
            body.remove("evidence");
        }
    }
    sm_signing::canonicalize(&Value::Object(body)).map_err(|_| "canonicalization")
}

pub(crate) fn link(receipt: &Value) -> Checked<String> {
    Ok(digest(&canonical(receipt, true)?))
}

fn signature(did: &str, message: &[u8], encoded: &str) -> Checked<()> {
    need(encoded.len() == 88, "signature_encoding")?;
    let raw = STANDARD.decode(encoded).map_err(|_| "signature_encoding")?;
    need(
        raw.len() == 64 && STANDARD.encode(&raw) == encoded,
        "signature_encoding",
    )?;
    let (alg, public) = parse_did_key(did).map_err(|_| "receipt_key")?;
    need(alg == SigAlg::Ed25519, "unsupported_algorithm")?;
    let verifier = verifier_for_key(alg, &public).map_err(|_| "receipt_key")?;
    need(verifier.verify(message, &raw), "receipt_signature")
}

pub(crate) fn verify_signature(receipt: &Value) -> Checked<()> {
    signature(
        string(receipt, "issuer_did")?,
        &canonical(receipt, false)?,
        string(receipt, "signature")?,
    )
}

pub(crate) fn timestamp(s: &str) -> Checked<DateTime<Utc>> {
    need(
        s.len() >= 20 && s.is_ascii() && &s[..4] != "0000",
        "timestamp",
    )?;
    let b = s.as_bytes();
    need(
        b[4] == b'-'
            && b[7] == b'-'
            && b[10] == b'T'
            && b[13] == b':'
            && b[16] == b':'
            && (0..19)
                .filter(|n| ![4, 7, 10, 13, 16].contains(n))
                .all(|n| b[n].is_ascii_digit())
            && &s[17..19] != "60",
        "timestamp",
    )?;
    let suffix = &s[19..];
    let zone = if let Some(fraction) = suffix.strip_prefix('.') {
        let count = fraction.bytes().take_while(u8::is_ascii_digit).count();
        need(count > 0, "timestamp")?;
        &fraction[count..]
    } else {
        suffix
    };
    need(
        zone == "Z"
            || (zone.len() == 6
                && matches!(zone.as_bytes()[0], b'+' | b'-')
                && zone.as_bytes()[3] == b':'
                && [1, 2, 4, 5]
                    .iter()
                    .all(|i| zone.as_bytes()[*i].is_ascii_digit())),
        "timestamp",
    )?;
    let parsed = DateTime::parse_from_rfc3339(s).map_err(|_| "timestamp")?;
    // The Python reference uses datetime.fromisoformat: sub-microsecond digits
    // are truncated, including at an authority expiry boundary.
    DateTime::from_timestamp(
        parsed.timestamp(),
        (parsed.timestamp_subsec_nanos() / 1000) * 1000,
    )
    .ok_or("timestamp")
}

pub(crate) fn issued(receipt: &Value) -> Checked<DateTime<Utc>> {
    utc_second(string(receipt, "issued_at")?)
}

pub(crate) fn utc_second(s: &str) -> Checked<DateTime<Utc>> {
    need(s.len() == 20 && s.ends_with('Z'), "timestamp")?;
    timestamp(s)
}

pub(crate) fn verify(
    receipt: &Value,
    grants: &BTreeMap<String, Value>,
    revocations: &[Value],
) -> Checked<()> {
    basic(receipt)?;
    let action = &receipt["action"];
    let category = string(action, "category")?;
    let gid = action.get("granted_by_receipt_id");
    need(
        category != "commitment_entered" || gid.is_some(),
        "missing_grant",
    )?;
    if let Some(gid) = gid {
        let gid = gid.as_str().ok_or("invalid_grant_reference")?;
        let grant = grants.get(gid).ok_or("missing_grant")?;
        basic(grant)?;
        let grant_action = &grant["action"];
        let payload = &grant_action["machine_payload"];
        need(
            string(grant, "receipt_id")? != string(receipt, "receipt_id")?
                && string(grant, "receipt_id")? == gid
                && string(grant_action, "category")? == "authority_granted"
                && string(grant_action, "outcome")? == "completed"
                && string(grant, "principal_did")? == string(receipt, "principal_did")?
                && string(payload, "granted_to_did")? == string(receipt, "issuer_did")?
                && strings(payload, "granted_scope")? == [category],
            "grant_binding",
        )?;
        need(
            !payload
                .as_object()
                .ok_or("grant_payload")?
                .contains_key("dat_grant_id")
                && !payload
                    .as_object()
                    .ok_or("grant_payload")?
                    .contains_key("dat_digest"),
            "unsupported_dat",
        )?;
        let at = issued(receipt)?;
        need(
            issued(grant)? <= at && at < timestamp(string(payload, "grant_expires_at")?)?,
            "grant_time_order",
        )?;
        for rev in revocations {
            let rev_action = &rev["action"];
            if rev_action["category"] != "authority_revoked"
                || rev_action["machine_payload"]["revokes_receipt_id"] != gid
                || rev["issuer_did"] != grant["principal_did"]
                || rev["principal_did"] != grant["principal_did"]
            {
                continue;
            }
            if string(rev, "issued_at")
                .and_then(timestamp)
                .is_ok_and(|t| t >= at)
            {
                continue;
            }
            if verify_signature(rev).is_ok() {
                return Err("held_grant_revoked");
            }
        }
    }
    Ok(())
}

pub(crate) fn basic(receipt: &Value) -> Checked<()> {
    keys(
        receipt,
        &[
            "version",
            "receipt_id",
            "issuer_did",
            "principal_did",
            "issued_at",
            "action",
            "signature",
        ],
        &["evidence", "extensions", "previous_receipt_hash"],
    )?;
    need(string(receipt, "version")? == "arp/0.2", "receipt_version")?;
    let id = string(receipt, "receipt_id")?;
    let uuid = Uuid::parse_str(id).map_err(|_| "receipt_id")?;
    need(
        uuid.get_version_num() == 4 && uuid.to_string() == id,
        "receipt_id",
    )?;
    issued(receipt)?;
    need(
        string(receipt, "issuer_did")? == string(receipt, "principal_did")?,
        "unsupported_delegation",
    )?;
    if let Some(previous) = receipt.get("previous_receipt_hash") {
        need(previous.as_str().is_some_and(hash), "receipt_link")?;
    }
    let action = &receipt["action"];
    keys(
        action,
        &["category", "human_summary", "outcome"],
        &[
            "counterparty_did",
            "granted_by_receipt_id",
            "machine_payload",
        ],
    )?;
    need(
        !string(action, "human_summary")?.is_empty(),
        "action_summary",
    )?;
    need(
        matches!(
            string(action, "category")?,
            "authority_granted"
                | "authority_revoked"
                | "commitment_entered"
                | "commitment_fulfilled"
                | "attestation_issued"
        ),
        "unsupported_category",
    )?;
    need(
        matches!(string(action, "outcome")?, "completed" | "partial"),
        "action_outcome",
    )?;
    if let Some(cp) = action.get("counterparty_did") {
        parse_did_key(cp.as_str().ok_or("counterparty")?).map_err(|_| "counterparty")?;
    }
    if let Some(value) = action.get("machine_payload") {
        need(value.is_object(), "machine_payload")?;
    }
    if let Some(ext) = receipt.get("extensions") {
        keys(ext, &["agencyreceipts.ai.task_acceptance"], &[])?;
    }
    if let Some(evidence) = receipt.get("evidence") {
        keys(evidence, &["witness_signatures"], &[])?;
        let witnesses = evidence["witness_signatures"]
            .as_array()
            .ok_or("witness_shape")?;
        need(witnesses.len() <= 64, "collection_limit")?;
        for witness in witnesses {
            keys(witness, &["signature"], &["witness_did", "signer_did"])?;
            need(
                witness.get("witness_did").is_some() || witness.get("signer_did").is_some(),
                "witness_shape",
            )?;
            for key in ["witness_did", "signer_did"] {
                if let Some(did) = witness.get(key) {
                    parse_did_key(did.as_str().ok_or("witness_shape")?)
                        .map_err(|_| "witness_shape")?;
                }
            }
            let encoded = string(witness, "signature")?;
            let raw = STANDARD.decode(encoded).map_err(|_| "witness_shape")?;
            need(
                encoded.len() == 88 && raw.len() == 64 && STANDARD.encode(raw) == encoded,
                "witness_shape",
            )?;
        }
    }
    verify_signature(receipt)
}

pub(crate) fn corroborated(receipt: &Value, provider: &str) -> Checked<()> {
    let witnesses = receipt["evidence"]["witness_signatures"]
        .as_array()
        .ok_or("agreement_unconfirmed")?;
    let bytes = canonical(receipt, false)?;
    need(
        witnesses.iter().any(|w| {
            let did = w
                .get("witness_did")
                .or_else(|| w.get("signer_did"))
                .and_then(Value::as_str);
            did == Some(provider)
                && string(w, "signature").is_ok_and(|s| signature(provider, &bytes, s).is_ok())
        }),
        "agreement_unconfirmed",
    )
}
