use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::models::{Agreement, Decision, Delivery, Dispute};
use crate::receipts::{self, issued, link, utc_second};
use crate::{Checked, MAX_INTEGER, Pins, criteria, digest, hash, keys, name, need, string};

const EXTENSION: &str = "agencyreceipts.ai.task_acceptance";

fn list<'a>(v: &'a Value, key: &str) -> Checked<&'a [Value]> {
    let arr = v
        .get(key)
        .and_then(Value::as_array)
        .ok_or("collection_required")?;
    need(arr.len() <= 64, "collection_limit")?;
    Ok(arr)
}

fn non_null(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Array(a) => a.iter().all(non_null),
        Value::Object(o) => o.values().all(non_null),
        _ => true,
    }
}

fn payload<T: DeserializeOwned>(receipt: &Value, kind: &str) -> Checked<T> {
    let payload = &receipt["extensions"][EXTENSION];
    need(
        non_null(payload)
            && string(payload, "profile")? == "task-acceptance/0.1"
            && string(payload, "kind")? == kind
            && name(string(payload, "task_id")?),
        "receipt_profile",
    )?;
    let category = if kind == "agreement" {
        "commitment_entered"
    } else if kind == "delivery" {
        "commitment_fulfilled"
    } else {
        "attestation_issued"
    };
    need(
        string(&receipt["action"], "category")? == category
            && (kind == "delivery" || string(&receipt["action"], "outcome")? == "completed"),
        "category_mismatch",
    )?;
    serde_json::from_value(payload.clone()).map_err(|_| "receipt_profile")
}

fn integer(n: &serde_json::Number) -> Checked<u64> {
    let f = n.as_f64().ok_or("integer_required")?;
    need(
        f >= 0.0 && f <= MAX_INTEGER as f64 && f.fract() == 0.0,
        "integer_required",
    )?;
    Ok(f as u64)
}

pub(crate) fn verify(
    bundle: &Value,
    result_raw: &[u8],
    pins: &Pins,
    held: &BTreeMap<String, Value>,
    revocations: &[Value],
    at: Option<DateTime<Utc>>,
) -> Checked<(String, bool)> {
    keys(
        bundle,
        &[
            "format",
            "agreement",
            "deliveries",
            "decisions",
            "disputes",
            "grants",
        ],
        &["foreign_receipts"],
    )?;
    need(
        string(bundle, "format")? == "arp.task-exchange/0.1",
        "bundle_profile",
    )?;
    if bundle.get("foreign_receipts").is_some() {
        need(
            list(bundle, "foreign_receipts")?.is_empty(),
            "unsupported_foreign_receipts",
        )?;
    }
    need(
        held.len() <= 64 && revocations.len() <= 64,
        "collection_limit",
    )?;
    let mut grants = held.clone();
    let mut seen = BTreeSet::new();
    for grant in list(bundle, "grants")? {
        let id = string(grant, "receipt_id")?;
        need(seen.insert(id), "duplicate_grant")?;
        grants.entry(id.into()).or_insert_with(|| grant.clone());
        let selected = grants.get(id).ok_or("missing_grant")?;
        receipts::basic(selected)?;
        need(
            string(&selected["action"], "category")? == "authority_granted"
                && string(&selected["action"], "outcome")? == "completed",
            "invalid_grant",
        )?;
    }
    let deliveries = list(bundle, "deliveries")?;
    let decisions = list(bundle, "decisions")?;
    let disputes = list(bundle, "disputes")?;
    let agreement = &bundle["agreement"];
    let records = std::iter::once(agreement)
        .chain(deliveries)
        .chain(decisions)
        .chain(disputes);
    let mut identities = BTreeMap::new();
    let mut times = BTreeMap::new();
    for r in records {
        receipts::verify(r, &grants, revocations)?;
        let hash = link(r)?;
        let identity = (string(r, "issuer_did")?, string(r, "receipt_id")?);
        if let Some(previous) = identities.insert(identity, hash.clone()) {
            need(previous == hash, "receipt_conflict")?;
        }
        times.insert(hash, issued(r)?);
    }
    let a: Agreement = payload(agreement, "agreement")?;
    let ah = link(agreement)?;
    need(
        a.profile == "task-acceptance/0.1"
            && a.kind == "agreement"
            && ah == pins.agreement
            && a.task_id == pins.task_id
            && a.task_digest == pins.request_digest
            && a.requester_did == pins.requester_did
            && a.requester_principal_did == pins.requester_did
            && a.decision_did == pins.requester_did
            && a.provider_did == pins.provider_did
            && a.provider_principal_did == pins.provider_did
            && string(agreement, "issuer_did")? == pins.requester_did
            && string(&agreement["action"], "counterparty_did")? == pins.provider_did,
        "agreement_binding",
    )?;
    need(
        a.policy == "artifact-and-criteria/0.1"
            && a.criteria == criteria()
            && a.criteria_digest
                == digest(&sm_signing::canonicalize(&a.criteria).map_err(|_| "criteria_digest")?),
        "criteria_binding",
    )?;
    receipts::corroborated(agreement, &pins.provider_did)?;
    let deadline = a.deadline.as_deref().map(utc_second).transpose()?;
    let mut revisions: BTreeMap<u64, (String, Option<String>)> = BTreeMap::new();
    let mut by_hash: BTreeMap<String, (&Value, Delivery)> = BTreeMap::new();
    let mut selected_count = 0;
    for receipt in deliveries {
        let d: Delivery = payload(receipt, "delivery")?;
        let h = link(receipt)?;
        selected_count += usize::from(h == pins.delivery);
        need(
            d.profile == "task-acceptance/0.1"
                && d.kind == "delivery"
                && d.agreement == ah
                && d.task_id == a.task_id
                && d.criteria_digest == a.criteria_digest
                && string(receipt, "issuer_did")? == pins.provider_did
                && string(&receipt["action"], "counterparty_did")? == pins.requester_did,
            "delivery_binding",
        )?;
        let time = issued(receipt)?;
        need(
            time >= issued(agreement)? && deadline.is_none_or(|end| time <= end),
            "delivery_time_order",
        )?;
        need(
            d.external_receipts.is_empty(),
            "unsupported_foreign_receipts",
        )?;
        need(
            !d.artifacts.is_empty() && d.artifacts.len() <= 64,
            "artifact_limit",
        )?;
        let mut ids = BTreeSet::new();
        for artifact in &d.artifacts {
            need(
                name(&artifact.id)
                    && ids.insert(&artifact.id)
                    && hash(&artifact.digest)
                    && !artifact.media_type.is_empty()
                    && artifact.media_type.len() <= 256
                    && artifact
                        .reference
                        .as_ref()
                        .is_none_or(|v| !v.is_empty() && v.len() <= 2048),
                "artifact_shape",
            )?;
            integer(&artifact.size)?;
        }
        let revision = integer(&d.revision)?;
        need(
            revision > 0 && d.previous_delivery.as_deref().is_none_or(hash),
            "revision_shape",
        )?;
        if let Some((previous, _)) =
            revisions.insert(revision, (h.clone(), d.previous_delivery.clone()))
        {
            need(previous == h, "delivery_conflict")?;
        }
        by_hash.insert(h, (receipt, d));
    }
    let mut previous = None;
    for (index, (revision, (h, prior))) in revisions.iter().enumerate() {
        need(
            *revision == index as u64 + 1 && *prior == previous,
            "revision_link",
        )?;
        previous = Some(h.clone());
    }
    need(selected_count == 1, "delivery_not_pinned")?;
    let (selected_receipt, selected) = by_hash.get(&pins.delivery).ok_or("delivery_not_pinned")?;
    need(selected.artifacts.len() == 1, "artifact_binding")?;
    let artifact = &selected.artifacts[0];
    need(
        artifact.id == "result"
            && artifact.digest == digest(result_raw)
            && integer(&artifact.size)? == result_raw.len() as u64
            && artifact.media_type == "application/json"
            && artifact.reference.is_none(),
        "artifact_binding",
    )?;
    let mut chosen: BTreeMap<String, (&Value, Decision)> = BTreeMap::new();
    for receipt in decisions {
        let d: Decision = payload(receipt, "decision")?;
        let (delivered, delivery) = by_hash.get(&d.delivery).ok_or("decision_binding")?;
        need(
            d.profile == "task-acceptance/0.1"
                && d.kind == "decision"
                && d.agreement == ah
                && d.task_id == a.task_id
                && string(receipt, "issuer_did")? == pins.requester_did
                && string(&receipt["action"], "counterparty_did")? == pins.provider_did
                && issued(receipt)? >= issued(delivered)?,
            "decision_binding",
        )?;
        let art_ids: BTreeSet<_> = delivery.artifacts.iter().map(|a| a.id.as_str()).collect();
        let art_hashes: BTreeSet<_> = delivery
            .artifacts
            .iter()
            .map(|a| a.digest.as_str())
            .collect();
        let accepted: BTreeSet<_> = d.accepted_artifacts.iter().map(String::as_str).collect();
        need(
            d.accepted_artifacts.len() <= 64
                && accepted.len() == d.accepted_artifacts.len()
                && accepted.is_subset(&art_ids),
            "accepted_artifacts",
        )?;
        need(
            d.results.len() == 1 && d.results[0].criterion_id == "exact-sum",
            "criterion_results",
        )?;
        let result = &d.results[0];
        need(
            matches!(result.status.as_str(), "pass" | "fail" | "not_checked")
                && result.evidence_digests.len() <= 64
                && result
                    .evidence_digests
                    .iter()
                    .all(|v| hash(v) && art_hashes.contains(v.as_str()))
                && (result.status != "pass" || !result.evidence_digests.is_empty()),
            "criterion_results",
        )?;
        match d.decision.as_str() {
            "accepted" => need(
                accepted == art_ids && result.status == "pass",
                "acceptance_contradiction",
            )?,
            "partially_accepted" => need(!accepted.is_empty(), "acceptance_contradiction")?,
            "rejected" => need(accepted.is_empty(), "acceptance_contradiction")?,
            _ => return Err("decision_shape"),
        }
        if let Some((old, _)) = chosen.get(&d.delivery) {
            need(link(old)? == link(receipt)?, "decision_conflict")?;
        }
        chosen.insert(d.delivery.clone(), (receipt, d));
    }
    let mut targets: BTreeSet<_> = by_hash.keys().cloned().collect();
    targets.insert(ah.clone());
    for (receipt, _) in chosen.values() {
        targets.insert(link(receipt)?);
    }
    for receipt in disputes {
        let d: Dispute = payload(receipt, "dispute")?;
        let issuer = string(receipt, "issuer_did")?;
        let cp = string(&receipt["action"], "counterparty_did")?;
        need(
            d.profile == "task-acceptance/0.1"
                && d.kind == "dispute"
                && d.agreement == ah
                && d.task_id == a.task_id
                && targets.contains(&d.target)
                && ((issuer == pins.requester_did && cp == pins.provider_did)
                    || (issuer == pins.provider_did && cp == pins.requester_did))
                && issued(receipt)? >= *times.get(&d.target).ok_or("dispute_binding")?
                && d.evidence_digests.len() <= 64
                && d.evidence_digests.iter().all(|v| hash(v)),
            "dispute_binding",
        )?;
    }
    let selected_decision = chosen.get(&pins.delivery);
    let live_receipt = selected_decision
        .map(|(r, _)| *r)
        .unwrap_or(selected_receipt);
    if let Some(now) = at {
        need(
            now.signed_duration_since(issued(live_receipt)?).abs() <= Duration::seconds(300),
            "receipt_freshness",
        )?;
    }
    let state = if !disputes.is_empty() {
        "disputed"
    } else {
        selected_decision
            .map(|(_, d)| d.decision.as_str())
            .unwrap_or("delivered")
    };
    Ok((state.into(), state == "accepted"))
}
