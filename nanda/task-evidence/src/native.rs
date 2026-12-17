//! Native task context and portable retained bytes; no request authentication.
//!
//! Callers obtain the task and agent ID from the native authenticated state API.
//! Task metadata supplies retained input/agreement/delivery pins. Operator
//! configuration supplies receipt keys. Offered bundles supply neither authority.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bindings::OperatorBindings;
use crate::{MAX_BYTES, PROFILE, Pins, hash, need};

#[derive(Deserialize)]
struct TaskBody {
    id: String,
    #[serde(rename = "contextId")]
    context_id: String,
    metadata: Metadata,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(rename = "nanda.task_input")]
    input: Input,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    format: String,
    provider_agent_id: String,
    binding_revision: String,
    request_digest: String,
    agreement: String,
    delivery: String,
}

/// Context read from a native caller-owned task, checked against operator pins.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeldTask {
    /// Native agent that owns the task, resolved from its state credential.
    pub owner_agent_id: String,
    /// Provider selected in the independently retained native task input.
    pub provider_agent_id: String,
    /// Operator binding revision used for current admission.
    pub binding_revision: String,
    /// Retained input and selected exchange references.
    pub pins: Pins,
}

/// Re-assess retained bytes against independently held native/owner key context.
/// A capsule's embedded pins are never used as their own trust source.
pub fn assess_capsule(
    bindings: &OperatorBindings,
    held: &HeldTask,
    capsule: &Capsule,
) -> Result<crate::Assessment, &'static str> {
    need(
        capsule.matches(held)
            && bindings.revision() == held.binding_revision
            && bindings.receipt_did(&held.owner_agent_id) == Some(held.pins.requester_did.as_str())
            && bindings.receipt_did(&held.provider_agent_id)
                == Some(held.pins.provider_did.as_str()),
        "native_task_binding",
    )?;
    let (bundle, request, result) = capsule.inputs()?;
    Ok(crate::assess(
        &bundle,
        &request,
        &result,
        &held.pins,
        &std::collections::BTreeMap::new(),
        bindings.revocations(),
        None,
    ))
}

/// Verify an exported artifact and its inner receipts against held context.
///
/// Returns independent findings and original payload bytes, with no server
/// credentials, network or current-authority inference. Expected context and
/// operator configuration must come from an independent trust source.
pub fn verify_capsule_export<'a>(
    bindings: &OperatorBindings,
    held: &HeldTask,
    artifact: &'a [u8],
) -> Result<(crate::Assessment, &'a [u8]), &'static str> {
    let pin = bindings.cose_pin(&held.owner_agent_id)?;
    let checked = pin
        .verify_cose(&held.owner_agent_id, artifact, None)
        .map_err(|_| "export_signature_or_binding")?;
    let capsule: Capsule =
        serde_json::from_slice(checked.payload()).map_err(|_| "export_profile")?;
    Ok((assess_capsule(bindings, held, &capsule)?, checked.payload()))
}

/// Decode metadata from an already authorized native task snapshot.
///
/// The caller must first authorize/read that task through native storage. This
/// function neither authenticates a request nor infers trust from receipt JSON.
/// Unrelated native task fields are ignored without rewriting/normalizing them;
/// duplicate known fields and malformed metadata refuse.
pub fn held_task(
    authenticated_agent: &str,
    task_id: &str,
    context_id: &str,
    native_body: &str,
    bindings: &OperatorBindings,
) -> Result<HeldTask, &'static str> {
    need(native_body.len() <= MAX_BYTES, "task_body_limit")?;
    let body: TaskBody = serde_json::from_str(native_body).map_err(|_| "native_task_context")?;
    let input = body.metadata.input;
    need(
        body.id == task_id
            && body.context_id == context_id
            && input.format == PROFILE
            && input.binding_revision == bindings.revision(),
        "native_task_binding",
    )?;
    need(
        Uuid::parse_str(authenticated_agent).is_ok()
            && Uuid::parse_str(&input.provider_agent_id).is_ok()
            && authenticated_agent != input.provider_agent_id
            && hash(&input.request_digest)
            && hash(&input.agreement)
            && hash(&input.delivery),
        "native_task_binding",
    )?;
    let requester = bindings
        .receipt_did(authenticated_agent)
        .ok_or("requester_binding_missing")?;
    let provider = bindings
        .receipt_did(&input.provider_agent_id)
        .ok_or("provider_binding_missing")?;
    need(requester != provider, "native_task_binding")?;
    Ok(HeldTask {
        owner_agent_id: authenticated_agent.into(),
        provider_agent_id: input.provider_agent_id,
        binding_revision: input.binding_revision,
        pins: Pins {
            task_id: task_id.into(),
            context_id: context_id.into(),
            requester_did: requester.into(),
            provider_did: provider.into(),
            request_digest: input.request_digest,
            agreement: input.agreement,
            delivery: input.delivery,
        },
    })
}

/// Original receipt inputs and their native attachment context, suitable for export.
///
/// No stored acceptance claim is trusted. Re-assess the bytes against held pins
/// and current known evidence. Offline verifiers must obtain those pins
/// independently; deserializing this object does not establish their truth.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Capsule {
    /// Versioned application profile.
    pub format: String,
    /// Native task owner.
    pub owner_agent_id: String,
    /// Native provider selected by the owner.
    pub provider_agent_id: String,
    /// Binding snapshot revision; never automatically advanced by a retry.
    pub binding_revision: String,
    /// Context retained at attachment; compare with independently held pins.
    pub pins: Pins,
    /// Original exchange JSON bytes, canonical padded base64.
    pub bundle: String,
    /// Original request JSON bytes, canonical padded base64.
    pub request: String,
    /// Original result JSON bytes, canonical padded base64.
    pub result: String,
}

/// Original bundle, request and result bytes, in that order.
pub type OriginalInputs = (Vec<u8>, Vec<u8>, Vec<u8>);

impl Capsule {
    /// Retain original bytes without changing receipt/native signing encodings.
    pub fn new(
        held: &HeldTask,
        bundle: &[u8],
        request: &[u8],
        result: &[u8],
    ) -> Result<Self, &'static str> {
        need(
            [bundle, request, result]
                .iter()
                .all(|b| !b.is_empty() && b.len() <= MAX_BYTES),
            "input_limit",
        )?;
        Ok(Self {
            format: PROFILE.into(),
            owner_agent_id: held.owner_agent_id.clone(),
            provider_agent_id: held.provider_agent_id.clone(),
            binding_revision: held.binding_revision.clone(),
            pins: held.pins.clone(),
            bundle: STANDARD.encode(bundle),
            request: STANDARD.encode(request),
            result: STANDARD.encode(result),
        })
    }

    /// Compare attachment context against a newly authorized native task read.
    #[must_use]
    pub fn matches(&self, held: &HeldTask) -> bool {
        self.format == PROFILE
            && self.owner_agent_id == held.owner_agent_id
            && self.provider_agent_id == held.provider_agent_id
            && self.binding_revision == held.binding_revision
            && self.pins == held.pins
    }

    /// Recover the original bytes, refusing noncanonical/oversized encodings.
    pub fn inputs(&self) -> Result<OriginalInputs, &'static str> {
        fn decode(raw: &str) -> Result<Vec<u8>, &'static str> {
            need(raw.len() <= MAX_BYTES.div_ceil(3) * 4, "input_limit")?;
            let bytes = STANDARD.decode(raw).map_err(|_| "base64_encoding")?;
            need(
                !bytes.is_empty() && bytes.len() <= MAX_BYTES && STANDARD.encode(&bytes) == raw,
                "base64_encoding",
            )?;
            Ok(bytes)
        }
        Ok((
            decode(&self.bundle)?,
            decode(&self.request)?,
            decode(&self.result)?,
        ))
    }
}
