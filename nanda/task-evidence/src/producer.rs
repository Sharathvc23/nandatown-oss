//! Native writers for the selected self-principal, one-delivery sum workflow.
//!
//! These create receipts, not platform permissions or side effects. Agent-held
//! signers are supplied by the caller; no key is generated, stored or enrolled.

use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, did_key, parse_did_key, verifier_for_key};
use uuid::Uuid;

use crate::models::Agreement;
use crate::receipts::{self, canonical, corroborated, issued, link, timestamp, utc_second};
use crate::{Checked, PROFILE, Pins, assess, criteria, digest, need, parse, request_info, string};

/// Original signed grant/agreement. A deserialized proposal is still untrusted.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    /// The self-principal grant for entering this commitment.
    pub grant: Value,
    /// The agreement, with provider witness after confirmation.
    pub agreement: Value,
}

fn identity(signer: &dyn Signer) -> Checked<String> {
    need(signer.alg() == SigAlg::Ed25519, "unsupported_algorithm")?;
    let public = signer.public_key_bytes();
    verifier_for_key(SigAlg::Ed25519, &public).map_err(|_| "receipt_key")?;
    Ok(did_key(SigAlg::Ed25519, &public))
}

fn issue(
    signer: &dyn Signer,
    id: Uuid,
    at: &str,
    action: Value,
    extension: Option<Value>,
) -> Checked<Value> {
    issue_linked(signer, id, at, action, extension, None)
}

pub(crate) fn issue_linked(
    signer: &dyn Signer,
    id: Uuid,
    at: &str,
    action: Value,
    extension: Option<Value>,
    previous: Option<&str>,
) -> Checked<Value> {
    utc_second(at)?;
    let did = identity(signer)?;
    let mut record = json!({"version":"arp/0.2","receipt_id":id.to_string(),"issuer_did":did,
        "principal_did":did,"issued_at":at,"action":action});
    if let Some(extension) = extension {
        record["extensions"] = json!({"agencyreceipts.ai.task_acceptance":extension});
    }
    if let Some(previous) = previous {
        record["previous_receipt_hash"] = json!(previous);
    }
    let sig = signer
        .sign(&canonical(&record, false)?)
        .map_err(|_| "receipt_signature")?;
    record["signature"] = json!(STANDARD.encode(sig));
    receipts::basic(&record)?;
    Ok(record)
}

/// Construct portable original request bytes using the existing bounded criterion.
pub fn sum_request(
    task_id: &str,
    context_id: &str,
    values: &[i64],
) -> Result<Vec<u8>, &'static str> {
    let value = json!({"format":PROFILE,"task_id":task_id,"context_id":context_id,"values":values});
    let raw = sm_signing::canonicalize(&value).map_err(|_| "request_encoding")?;
    request_info(&raw)?;
    Ok(raw)
}

/// Sign the selected agreement and a commitment-only self-principal grant.
/// Stable UUIDv4 IDs are supplied/retained by the caller for retry semantics.
pub fn propose(
    signer: &dyn Signer,
    provider_did: &str,
    request_raw: &[u8],
    at: &str,
    expires: &str,
    grant_id: Uuid,
    agreement_id: Uuid,
) -> Result<Proposal, &'static str> {
    let info = request_info(request_raw)?;
    let requester = identity(signer)?;
    let (alg, key) = parse_did_key(provider_did).map_err(|_| "provider_key")?;
    need(
        alg == SigAlg::Ed25519 && requester != provider_did,
        "provider_key",
    )?;
    verifier_for_key(alg, &key).map_err(|_| "provider_key")?;
    need(utc_second(at)? < timestamp(expires)?, "grant_time_order")?;
    let grant = issue(
        signer,
        grant_id,
        at,
        json!({"category":"authority_granted","human_summary":"Agree task.","outcome":"completed",
        "machine_payload":{"granted_to_did":requester,"granted_scope":["commitment_entered"],"grant_expires_at":expires}}),
        None,
    )?;
    let criteria = criteria();
    let criteria_digest =
        digest(&sm_signing::canonicalize(&criteria).map_err(|_| "criteria_digest")?);
    let agreement = issue(
        signer,
        agreement_id,
        at,
        json!({"category":"commitment_entered","human_summary":"Agreed task acceptance criteria.",
        "outcome":"completed","counterparty_did":provider_did,"granted_by_receipt_id":grant_id.to_string()}),
        Some(
            json!({"profile":"task-acceptance/0.1","kind":"agreement","task_id":info.task_id,"task_digest":info.request_digest,
            "requester_did":requester,"requester_principal_did":requester,"provider_did":provider_did,"provider_principal_did":provider_did,
            "decision_did":requester,"criteria":criteria,"criteria_digest":criteria_digest,"policy":"artifact-and-criteria/0.1"}),
        ),
    )?;
    let proposal = Proposal { grant, agreement };
    validate(&proposal, request_raw, &[])?;
    Ok(proposal)
}

fn validate(proposal: &Proposal, request_raw: &[u8], revocations: &[Value]) -> Checked<Agreement> {
    let info = request_info(request_raw)?;
    let mut grants = BTreeMap::new();
    grants.insert(
        string(&proposal.grant, "receipt_id")?.into(),
        proposal.grant.clone(),
    );
    receipts::verify(&proposal.agreement, &grants, revocations)?;
    let payload = &proposal.agreement["extensions"]["agencyreceipts.ai.task_acceptance"];
    let a: Agreement = serde_json::from_value(payload.clone()).map_err(|_| "agreement_profile")?;
    need(
        a.profile == "task-acceptance/0.1"
            && a.kind == "agreement"
            && a.task_id == info.task_id
            && a.task_digest == info.request_digest
            && a.requester_did == string(&proposal.agreement, "issuer_did")?
            && a.requester_principal_did == a.requester_did
            && a.provider_principal_did == a.provider_did
            && a.decision_did == a.requester_did
            && a.requester_did != a.provider_did
            && string(&proposal.agreement["action"], "counterparty_did")? == a.provider_did
            && a.policy == "artifact-and-criteria/0.1"
            && a.criteria == criteria()
            && a.criteria_digest
                == digest(&sm_signing::canonicalize(&a.criteria).map_err(|_| "criteria_digest")?)
            && a.deadline.is_none()
            && payload.get("deadline").is_none(),
        "agreement_binding",
    )?;
    Ok(a)
}

/// Confirm only this supported request/agreement using the selected provider key.
/// An identical existing valid provider witness is returned without duplication.
pub fn confirm(
    signer: &dyn Signer,
    proposal: &Proposal,
    request_raw: &[u8],
    revocations: &[Value],
) -> Result<Proposal, &'static str> {
    let a = validate(proposal, request_raw, revocations)?;
    need(identity(signer)? == a.provider_did, "provider_binding")?;
    if corroborated(&proposal.agreement, &a.provider_did).is_ok() {
        return Ok(proposal.clone());
    }
    let mut proposal = proposal.clone();
    let bytes = canonical(&proposal.agreement, false)?;
    let sig = signer.sign(&bytes).map_err(|_| "receipt_signature")?;
    let object = proposal
        .agreement
        .as_object_mut()
        .ok_or("agreement_profile")?;
    let evidence = object
        .entry("evidence")
        .or_insert_with(|| json!({"witness_signatures":[]}));
    let witnesses = evidence["witness_signatures"]
        .as_array_mut()
        .ok_or("witness_shape")?;
    need(witnesses.len() < 64, "collection_limit")?;
    witnesses.push(json!({"witness_did":a.provider_did,"signature":STANDARD.encode(sig)}));
    receipts::basic(&proposal.agreement)?;
    corroborated(&proposal.agreement, &a.provider_did)?;
    Ok(proposal)
}

/// Record a signed first delivery. A wrong result may still be delivered;
/// independent recipient assessment below decides its correctness.
pub fn deliver(
    signer: &dyn Signer,
    proposal: &Proposal,
    request_raw: &[u8],
    result_raw: &[u8],
    id: Uuid,
    at: &str,
) -> Result<Value, &'static str> {
    let a = validate(proposal, request_raw, &[])?;
    need(
        identity(signer)? == a.provider_did && utc_second(at)? >= issued(&proposal.agreement)?,
        "delivery_binding",
    )?;
    corroborated(&proposal.agreement, &a.provider_did)?;
    parse(result_raw)?;
    issue(
        signer,
        id,
        at,
        json!({"category":"commitment_fulfilled","human_summary":"Delivered task artifacts.","outcome":"completed",
        "counterparty_did":a.requester_did}),
        Some(
            json!({"profile":"task-acceptance/0.1","kind":"delivery","task_id":a.task_id,
        "agreement":link(&proposal.agreement)?,"criteria_digest":a.criteria_digest,"revision":1,
        "artifacts":[{"id":"result","digest":digest(result_raw),"size":result_raw.len(),"media_type":"application/json"}]}),
        ),
    )
}

/// Held inputs for the recipient's independent assessment, not offered trust pins.
pub struct DecisionInput<'a> {
    /// Original request bytes retained independently of the provider.
    pub request: &'a [u8],
    /// Delivered original result bytes.
    pub result: &'a [u8],
    /// Independently selected agreement/delivery/context/party references.
    pub pins: &'a Pins,
    /// Explicit known revocations; does not discover unseen events.
    pub revocations: &'a [Value],
    /// Stable UUIDv4 for this decision.
    pub receipt_id: Uuid,
    /// Claimed UTC second-precision issue time.
    pub issued_at: &'a str,
}

/// Sign an acceptance/rejection only after the real independent assessor runs.
pub fn decide(
    signer: &dyn Signer,
    proposal: &Proposal,
    delivery: &Value,
    input: DecisionInput<'_>,
) -> Result<Value, &'static str> {
    need(
        identity(signer)? == input.pins.requester_did,
        "requester_binding",
    )?;
    let preliminary = bundle(proposal, std::slice::from_ref(delivery), &[]);
    let report = assess(
        &serde_json::to_vec(&preliminary).map_err(|_| "bundle_encoding")?,
        input.request,
        input.result,
        input.pins,
        &BTreeMap::new(),
        input.revocations,
        None,
    );
    need(report.evidence_verified, "unverified_delivery")?;
    let decision = issue(
        signer,
        input.receipt_id,
        input.issued_at,
        json!({"category":"attestation_issued",
        "human_summary":"Recorded a task acceptance decision.","outcome":"completed","counterparty_did":input.pins.provider_did}),
        Some(
            json!({"profile":"task-acceptance/0.1","kind":"decision","task_id":input.pins.task_id,"agreement":input.pins.agreement,
            "delivery":input.pins.delivery,"decision":if report.correct {"accepted"} else {"rejected"},
            "accepted_artifacts":if report.correct {vec!["result"]} else {vec![]},
            "results":[{"criterion_id":"exact-sum","status":if report.correct {"pass"} else {"fail"},"evidence_digests":[digest(input.result)]}]}),
        ),
    )?;
    let final_bundle = bundle(
        proposal,
        std::slice::from_ref(delivery),
        std::slice::from_ref(&decision),
    );
    let checked = assess(
        &serde_json::to_vec(&final_bundle).map_err(|_| "bundle_encoding")?,
        input.request,
        input.result,
        input.pins,
        &BTreeMap::new(),
        input.revocations,
        None,
    );
    need(checked.evidence_verified, "invalid_decision")?;
    Ok(decision)
}

/// Retain the selected original records as the existing ARP exchange format.
/// This function alone performs no verification or acceptance.
#[must_use]
pub fn bundle(proposal: &Proposal, deliveries: &[Value], decisions: &[Value]) -> Value {
    json!({"format":"arp.task-exchange/0.1","agreement":proposal.agreement,"grants":[proposal.grant],
        "deliveries":deliveries,"decisions":decisions,"disputes":[]})
}

/// The existing receipt link, unchanged by detached witness metadata.
pub fn receipt_link(receipt: &Value) -> Result<String, &'static str> {
    link(receipt)
}
