//! Original ARP attestation framing for bounded native observations.
//! Signatures establish the pinned observer's statement, not its truth.
use serde_json::Value;
use sm_signing::Signer;
use uuid::Uuid;

use crate::{Checked, digest, need, parse, receipts, string};

#[derive(Clone, Debug)]
pub struct Verified {
    pub receipt: Value,
    pub receipt_id: String,
    pub issuer: String,
    pub at: i64,
    pub previous: Option<String>,
    pub link: String,
    pub payload: Value,
}

/// Verify the existing self-principal ARP profile against an independently held
/// issuer. Collection membership, causal links, time and application semantics
/// remain the consumer's responsibility. Witnesses and task extensions refuse.
pub fn verify(raw: &[u8], expected_issuer: &str) -> Checked<Verified> {
    let receipt = parse(raw)?;
    receipts::basic(&receipt)?;
    need(
        string(&receipt, "issuer_did")? == expected_issuer
            && receipt["action"]["category"] == "attestation_issued"
            && receipt["action"]["outcome"] == "completed"
            && receipt.get("extensions").is_none()
            && receipt.get("evidence").is_none()
            && receipt["action"].get("granted_by_receipt_id").is_none(),
        "attestation_binding",
    )?;
    let payload = receipt["action"]["machine_payload"].clone();
    need(payload.is_object(), "attestation_payload")?;
    Ok(Verified {
        receipt_id: string(&receipt, "receipt_id")?.into(),
        issuer: expected_issuer.into(),
        at: receipts::issued(&receipt)?.timestamp(),
        previous: receipt
            .get("previous_receipt_hash")
            .and_then(Value::as_str)
            .map(str::to_owned),
        link: receipts::link(&receipt)?,
        payload,
        receipt,
    })
}

/// Issue an ARP attestation with the existing writer, JCS and Ed25519 backend.
/// A retained head must be supplied by the caller; this does not create a log.
pub fn issue(
    signer: &dyn Signer,
    id: Uuid,
    at: &str,
    payload: Value,
    previous: Option<&str>,
) -> Checked<Value> {
    need(payload.is_object(), "attestation_payload")?;
    crate::producer::issue_linked(
        signer,
        id,
        at,
        serde_json::json!({
            "category":"attestation_issued", "human_summary":"Bounded native observation.",
            "outcome":"completed", "machine_payload":payload
        }),
        None,
        previous,
    )
}

/// The same canonical receipt link used by the task-evidence verifier.
pub fn link(receipt: &Value) -> Checked<String> {
    Ok(digest(&receipts::canonical(receipt, true)?))
}
