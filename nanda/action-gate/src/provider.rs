//! ACT detached ES256 provider receipts; keys/profile are operator pins.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Result, canonical, digest, hash, label, need, parse};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
    pub kid: String,
}

impl Key {
    pub fn point(&self) -> Result<Vec<u8>> {
        need(self.kty == "EC" && self.crv == "P-256", "provider_key")?;
        let mut point = vec![4];
        for text in [&self.x, &self.y] {
            let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| "provider_key")?;
            need(
                bytes.len() == 32 && URL_SAFE_NO_PAD.encode(&bytes) == *text,
                "provider_key",
            )?;
            point.extend(bytes);
        }
        let thumb = URL_SAFE_NO_PAD.encode(sha2_bytes(&canonical(
            &json!({"kty":"EC","crv":"P-256","x":self.x,"y":self.y}),
        )?));
        need(thumb == self.kid, "provider_key_thumbprint")?;
        Ok(point)
    }
}

fn sha2_bytes(raw: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(raw).to_vec()
}

/// Preserve transmitted protected-header bytes, reconstruct only the detached
/// payload using ACT's pinned RFC8785 rule. No claims are trusted from a key
/// delivered in the receipt itself.
pub fn verify_signature(receipt: &Value, signature: &str, key: &Key) -> Result<()> {
    need(signature.len() <= 1024, "provider_signature")?;
    let (header, sig) = signature.split_once("..").ok_or("provider_signature")?;
    need(
        !header.is_empty() && !sig.contains('.'),
        "provider_signature",
    )?;
    let raw_header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| "provider_header")?;
    need(
        URL_SAFE_NO_PAD.encode(&raw_header) == header,
        "provider_header",
    )?;
    let h = parse(&raw_header)?;
    need(
        h == json!({"alg":"ES256","kid":key.kid,"typ":"JOSE"}),
        "provider_header",
    )?;
    need(
        receipt["attestation"] == json!({"format":"provider_signature","reference":key.kid}),
        "provider_attestation",
    )?;
    let signature = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| "provider_signature")?;
    need(
        signature.len() == 64 && URL_SAFE_NO_PAD.encode(&signature) == sig,
        "provider_signature",
    )?;
    let signing = format!("{header}.{}", URL_SAFE_NO_PAD.encode(canonical(receipt)?));
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.point()?)
        .verify(signing.as_bytes(), &signature)
        .map_err(|_| "provider_signature")
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub endpoint: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub provider_id: String,
    pub environment_id: String,
    pub resource_scope: String,
    pub covered_path: String,
    pub key: Key,
}

impl Profile {
    pub fn validate(&self) -> Result<()> {
        need(
            [
                &self.endpoint,
                &self.profile_id,
                &self.profile_version,
                &self.provider_id,
                &self.environment_id,
                &self.resource_scope,
                &self.covered_path,
            ]
            .iter()
            .all(|s| label(s))
                && hash(&self.profile_digest),
            "provider_profile",
        )?;
        self.key.point()?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub occurrence_key: String,
    pub operation_id: String,
    pub admission: String,
    pub admitted_executor_epoch: u64,
    pub native_status: String,
    pub native_reference: Option<String>,
    pub calling_account_id: Option<String>,
}

pub struct FenceContext<'a> {
    pub owner: &'a str,
    pub tenant: &'a str,
    pub job: &'a str,
    pub epoch: u64,
    pub generation: u64,
    pub retired_epoch: u64,
    pub previous_sequence: u64,
    pub previous_digest: Option<&'a str>,
}

/// Verify the selected sealed ACT receipt. Late-adoption prior_activity is a
/// separate unsupported profile, not silently ignored.
pub fn fence(
    receipt: &Value,
    signature: &str,
    profile: &Profile,
    ctx: &FenceContext<'_>,
) -> Result<Vec<Entry>> {
    profile.validate()?;
    verify_signature(receipt, signature, &profile.key)?;
    let o = receipt.as_object().ok_or("fence_shape")?;
    let required = [
        "schema_version",
        "kind",
        "receipt_id",
        "profile",
        "scope",
        "adopted",
        "sealed_through_executor_epoch",
        "provider_sequence",
        "issued_at",
        "sealing",
        "sealed_occurrences",
        "negative_result_complete",
        "attestation",
        "receipt_digest",
    ];
    need(
        required.iter().all(|k| o.contains_key(*k))
            && o.keys()
                .all(|k| required.contains(&k.as_str()) || k == "fixture_only"),
        "fence_shape",
    )?;
    need(
        receipt.get("fixture_only").is_none_or(|v| v == false)
            && receipt["schema_version"] == "0.1.0-draft"
            && receipt["kind"] == "fence_adoption_receipt"
            && receipt["receipt_id"].as_str().is_some_and(label),
        "fence_shape",
    )?;
    need(
        receipt["profile"]
            == json!({"profile_id":profile.profile_id,"profile_version":profile.profile_version,"profile_digest":profile.profile_digest}),
        "fence_profile",
    )?;
    need(
        receipt["scope"]
            == json!({"owner_id":ctx.owner,"tenant_id":ctx.tenant,"job_id":ctx.job,
        "provider_id":profile.provider_id,"environment_id":profile.environment_id,"resource_scope":profile.resource_scope,
        "covered_paths":[profile.covered_path]}),
        "fence_scope",
    )?;
    need(
        receipt["adopted"]
            == json!({"executor_epoch":ctx.epoch,"recovery_generation":ctx.generation})
            && receipt["sealed_through_executor_epoch"].as_u64() == Some(ctx.retired_epoch)
            && ctx.retired_epoch < ctx.epoch,
        "fence_epoch",
    )?;
    need(
        receipt["sealing"] == "sealed" && receipt["negative_result_complete"] == true,
        "unsealed_fence",
    )?;
    chrono::DateTime::parse_from_rfc3339(receipt["issued_at"].as_str().ok_or("fence_time")?)
        .map_err(|_| "fence_time")?;
    let sequence = receipt["provider_sequence"]
        .as_u64()
        .ok_or("fence_sequence")?;
    let reference = receipt["receipt_digest"].as_str().ok_or("fence_digest")?;
    let mut body = o.clone();
    body.remove("receipt_digest");
    need(
        hash(reference) && digest(&canonical(&Value::Object(body))?) == reference,
        "fence_digest",
    )?;
    need(
        sequence > 0
            && sequence >= ctx.previous_sequence
            && (sequence != ctx.previous_sequence || ctx.previous_digest == Some(reference)),
        "fence_sequence",
    )?;
    let entries: Vec<Entry> = serde_json::from_value(receipt["sealed_occurrences"].clone())
        .map_err(|_| "fence_entries")?;
    need(entries.len() <= 1024, "fence_entries")?;
    let mut seen = std::collections::BTreeSet::new();
    for e in &entries {
        need(
            hash(&e.occurrence_key)
                && label(&e.operation_id)
                && seen.insert(&e.operation_id)
                && matches!(e.admission.as_str(), "admitted" | "refused_no_effect")
                && e.admitted_executor_epoch <= ctx.retired_epoch
                && label(&e.native_status)
                && e.native_reference.as_ref().is_none_or(|v| label(v))
                && e.calling_account_id.as_ref().is_none_or(|v| label(v)),
            "fence_entries",
        )?;
    }
    Ok(entries)
}
