//! Bounded original LOCP verdict verification. Documents are unsigned; native
//! claims must commit the verified reference inside their signed AAE evidence.
#![forbid(unsafe_code)]
pub mod native;
use chrono::{Datelike, NaiveDate};
use nanda_action_gate::{MAX_INTEGER, Result, canonical, digest, label, need};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sm_signing::{SigAlg, verifier_for_key};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &str = "nanda.locp/1";
pub fn sha(v: &Value) -> Result<String> {
    Ok(format!("sha256:{}", digest(&canonical(v)?)))
}
fn fields(v: &Value, names: &[&str]) -> Result<()> {
    need(
        v.as_object()
            .is_some_and(|o| o.len() == names.len() && names.iter().all(|n| o.contains_key(*n))),
        "locp_shape",
    )
}
fn hex_value(s: &str, len: usize) -> Result<Vec<u8>> {
    let bytes = hex::decode(s).map_err(|_| "locp_hex")?;
    need(bytes.len() == len && hex::encode(&bytes) == s, "locp_hex")?;
    Ok(bytes)
}
fn signature(key: &str, sig: &str, body: &Value) -> Result<()> {
    let key = hex_value(key, 32)?;
    let sig = hex_value(sig, 64)?;
    let verifier = verifier_for_key(SigAlg::Ed25519, &key).map_err(|_| "locp_key")?;
    need(verifier.verify(&canonical(body)?, &sig), "locp_signature")
}
pub fn day(s: &str) -> Result<NaiveDate> {
    let d = NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|_| "locp_day")?;
    need(
        (1..=9999).contains(&d.year()) && d.format("%Y-%m-%d").to_string() == s,
        "locp_day",
    )?;
    Ok(d)
}
fn scalar(v: &Value) -> bool {
    v.is_null()
        || v.is_boolean()
        || v.as_str().is_some_and(|s| s.len() <= 4096)
        || v.as_i64().is_some_and(|v| v.unsigned_abs() <= MAX_INTEGER)
}
fn path(s: &str) -> bool {
    label(s)
        && s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub field: String,
    pub operator: String,
    pub value: Value,
    #[serde(default = "yes")]
    pub required: bool,
    #[serde(default)]
    pub discretionary: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub error_message: String,
}
fn yes() -> bool {
    true
}
fn active() -> String {
    "ACTIVE".into()
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, rename = "$schema")]
    pub schema: Option<String>,
    pub rule_id: String,
    pub agency: String,
    pub cfr_reference: String,
    pub version: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "active")]
    pub status: String,
    pub effective_date: String,
    #[serde(default)]
    pub end_date: Option<String>,
    pub conditions: Vec<Condition>,
}
impl Policy {
    pub fn load(v: &Value, on: NaiveDate) -> Result<Self> {
        need(canonical(v)?.len() <= 65_536, "locp_policy_limit")?;
        let p: Self = serde_json::from_value(v.clone()).map_err(|_| "unsupported_locp_policy")?;
        need(
            label(&p.rule_id)
                && p.rule_id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && [&p.agency, &p.cfr_reference, &p.version]
                    .iter()
                    .all(|s| label(s))
                && p.conditions.len() <= 64
                && p.schema
                    .as_deref()
                    .is_none_or(|s| s == "https://stellarminds.ai/schemas/mrr/v1"),
            "locp_policy",
        )?;
        let start = day(&p.effective_date)?;
        need(
            p.status == "ACTIVE"
                && start <= on
                && p.end_date
                    .as_deref()
                    .map(day)
                    .transpose()?
                    .is_none_or(|e| e > on && e > start),
            "locp_not_in_force",
        )?;
        for c in &p.conditions {
            need(path(&c.field), "locp_path")?;
            match c.operator.as_str() {
                "==" | "!=" | "contains" => need(scalar(&c.value), "unsupported_locp_value")?,
                "<" | "<=" | ">" | ">=" => need(
                    c.value.as_i64().is_some() && scalar(&c.value),
                    "unsupported_locp_value",
                )?,
                "in" | "not_in" => need(
                    c.value
                        .as_array()
                        .is_some_and(|a| a.len() <= 32 && a.iter().all(scalar)),
                    "unsupported_locp_value",
                )?,
                _ => return Err("unsupported_locp_operator"),
            }
        }
        Ok(p)
    }
}
pub fn verify_policy(
    v: &Value,
    signed: &Value,
    keys: &BTreeMap<String, String>,
    on: NaiveDate,
) -> Result<Policy> {
    let p = Policy::load(v, on)?;
    fields(signed, &["authority", "policy_hash", "sig"])?;
    let authority = signed["authority"].as_str().ok_or("locp_authority")?;
    need(signed["policy_hash"] == sha(v)?, "locp_policy_hash")?;
    let key = keys.get(authority).ok_or("locp_authority")?;
    signature(
        key,
        signed["sig"].as_str().ok_or("locp_signature")?,
        &json!({"purpose":"locp-policy/1","authority":authority,"policy_hash":signed["policy_hash"]}),
    )?;
    Ok(p)
}
fn compare(op: &str, a: &Value, b: &Value) -> bool {
    match op {
        "==" => a == b,
        "!=" => a != b,
        "<" | "<=" | ">" | ">=" => a.as_i64().zip(b.as_i64()).is_some_and(|(a, b)| match op {
            "<" => a < b,
            "<=" => a <= b,
            ">" => a > b,
            _ => a >= b,
        }),
        "in" | "not_in" => {
            let found = b.as_array().is_some_and(|v| v.contains(a));
            if op == "in" { found } else { !found }
        }
        "contains" => {
            a.as_array().is_some_and(|v| v.contains(b))
                || a.as_str()
                    .zip(b.as_str())
                    .is_some_and(|(a, b)| a.contains(b))
        }
        _ => false,
    }
}
/// Outcome and original trace rows for the selected flat scalar facts. No
/// evaluator plugins, formulas, regex or ignored unknown policy members.
pub fn replay(policy: &Policy, facts: &BTreeMap<String, Value>) -> Result<(String, Value)> {
    need(
        facts.len() <= 64 && facts.iter().all(|(p, v)| path(p) && scalar(v)),
        "locp_facts",
    )?;
    let mut rows = Vec::new();
    let mut required = Vec::new();
    for c in &policy.conditions {
        let actual = facts.get(&c.field).filter(|v| !v.is_null());
        let review = actual.is_none() && c.discretionary;
        let passed = actual
            .map(|a| compare(&c.operator, a, &c.value))
            .unwrap_or(!c.required && !c.discretionary);
        rows.push(json!({"field":c.field,"operator":c.operator,"required":c.required,"threshold":if actual.is_some(){c.value.clone()}else{Value::Null},"passed":passed,"not_applicable":false,"needs_review":review,"error":false}));
        if c.required {
            required.push((passed, review));
        }
    }
    let outcome = if required.is_empty() {
        "NOT_APPLICABLE"
    } else if required.iter().all(|v| v.0) {
        "COMPLIANT"
    } else if required.iter().filter(|v| !v.0).all(|v| v.1) {
        "NEEDS_REVIEW"
    } else if required.iter().any(|v| v.0) {
        "PARTIAL"
    } else {
        "NON_COMPLIANT"
    };
    Ok((outcome.into(), Value::Array(rows)))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub authorities: BTreeMap<String, String>,
    pub attesters: BTreeMap<String, String>,
    pub required_attesters: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub optional_attesters: BTreeMap<String, Vec<String>>,
}
impl Trust {
    pub fn validate(&self) -> Result<()> {
        for pins in [&self.authorities, &self.attesters] {
            need(!pins.is_empty() && pins.len() <= 32, "locp_trust_limit")?;
            for (name, key) in pins {
                need(label(name), "locp_key_name")?;
                verifier_for_key(SigAlg::Ed25519, &hex_value(key, 32)?).map_err(|_| "locp_key")?;
            }
        }
        need(
            self.required_attesters.len() + self.optional_attesters.len() <= 64,
            "locp_trust_limit",
        )?;
        for (p, names) in self
            .required_attesters
            .iter()
            .chain(self.optional_attesters.iter())
        {
            need(
                path(p)
                    && !names.is_empty()
                    && names.len() <= 32
                    && names.iter().all(|n| self.attesters.contains_key(n)),
                "locp_attester_scope",
            )?;
        }
        need(
            self.required_attesters
                .keys()
                .all(|p| !self.optional_attesters.contains_key(p)),
            "locp_attester_scope",
        )
    }
}
pub struct Context<'a> {
    pub subject: &'a str,
    pub audience: &'a str,
    pub nonce: &'a str,
    pub now: i64,
    pub max_fact_age: i64,
}
/// Complete supported-document verification, returning facts and the exact
/// unsigned document's reference. Request authority comes from the native
/// challenge plus the later signed AAE commitment, not document labels alone.
pub fn verify(
    document: &Value,
    policy: &Value,
    disclosures: &Value,
    trust: &Trust,
    ctx: &Context<'_>,
) -> Result<(BTreeMap<String, Value>, Value)> {
    trust.validate()?;
    need(
        canonical(document)?.len() <= 65_536 && canonical(disclosures)?.len() <= 131_072,
        "locp_input_limit",
    )?;
    let now = chrono::DateTime::from_timestamp(ctx.now, 0).ok_or("locp_time")?;
    fields(
        document,
        &[
            "type", "subject", "rule_id", "policy", "as_of", "inputs", "outcome", "trace",
            "audience", "nonce",
        ],
    )?;
    need(
        document["type"] == "locp-verdict/1"
            && document["subject"] == ctx.subject
            && document["audience"] == ctx.audience
            && document["nonce"] == ctx.nonce
            && label(ctx.subject)
            && label(ctx.audience)
            && label(ctx.nonce)
            && ctx.nonce.len() >= 16,
        "locp_binding",
    )?;
    need(
        document["as_of"]
            .as_str()
            .map(day)
            .transpose()?
            .is_some_and(|d| d == now.date_naive()),
        "locp_day",
    )?;
    let p = verify_policy(
        policy,
        &document["policy"],
        &trust.authorities,
        now.date_naive(),
    )?;
    need(document["rule_id"] == p.rule_id, "locp_policy_binding")?;
    let input = &document["inputs"];
    fields(input, &["leaves", "commitment", "attesters"])?;
    let offered = input["leaves"].as_array().ok_or("locp_leaves")?;
    let attesters = input["attesters"].as_object().ok_or("locp_attesters")?;
    let disclosures = disclosures.as_array().ok_or("locp_disclosures")?;
    need(
        offered.len() <= 64
            && disclosures.len() == offered.len()
            && attesters.len() == offered.len()
            && (1..=300).contains(&ctx.max_fact_age),
        "locp_disclosures",
    )?;
    let mut facts = BTreeMap::new();
    let mut leaves = BTreeSet::new();
    for disclosure in disclosures {
        fields(disclosure, &["attestation", "salt"])?;
        let att = &disclosure["attestation"];
        fields(
            att,
            &["attester", "subject", "path", "value", "observed_at", "sig"],
        )?;
        let path = att["path"].as_str().ok_or("locp_path")?;
        let name = att["attester"].as_str().ok_or("locp_attester")?;
        let allowed = trust
            .required_attesters
            .get(path)
            .or_else(|| trust.optional_attesters.get(path))
            .ok_or("locp_attester_scope")?;
        need(
            allowed.iter().any(|n| n == name)
                && attesters.get(path) == Some(&json!(name))
                && att["subject"] == ctx.subject
                && scalar(&att["value"]),
            "locp_attester_scope",
        )?;
        let observed =
            chrono::DateTime::parse_from_rfc3339(att["observed_at"].as_str().ok_or("locp_time")?)
                .map_err(|_| "locp_time")?;
        need(
            observed.to_utc() <= now
                && now.signed_duration_since(observed.to_utc())
                    <= chrono::Duration::seconds(ctx.max_fact_age),
            "locp_fact_freshness",
        )?;
        let mut signed = att.as_object().unwrap().clone();
        let sig = signed
            .remove("sig")
            .and_then(|s| s.as_str().map(str::to_owned))
            .ok_or("locp_signature")?;
        signed.insert("purpose".into(), json!("locp-fact/1"));
        signature(
            trust.attesters.get(name).ok_or("locp_attester")?,
            &sig,
            &Value::Object(signed),
        )?;
        let salt = disclosure["salt"].as_str().ok_or("locp_salt")?;
        hex_value(salt, 16)?;
        need(
            facts
                .insert(path.to_owned(), att["value"].clone())
                .is_none(),
            "locp_duplicate_fact",
        )?;
        need(
            leaves.insert(sha(&json!({"path":path,"value":att["value"],"salt":salt}))?),
            "locp_duplicate_fact",
        )?;
    }
    need(
        trust
            .required_attesters
            .keys()
            .all(|p| facts.contains_key(p)),
        "locp_required_fact",
    )?;
    // Reject overlapping dotted paths even though this evaluator uses a flat
    // representation; original LOCP cannot build an unambiguous nested state.
    for p in facts.keys() {
        need(
            facts
                .keys()
                .all(|q| p == q || !q.starts_with(&(p.to_string() + "."))),
            "locp_overlapping_fact",
        )?;
    }
    let leaves: Vec<_> = leaves.into_iter().collect();
    need(
        input["leaves"] == json!(leaves) && input["commitment"] == sha(&json!(leaves))?,
        "locp_commitment",
    )?;
    let (outcome, trace) = replay(&p, &facts)?;
    need(
        document["outcome"] == outcome && document["trace"] == sha(&trace)?,
        "locp_replay",
    )?;
    Ok((
        facts,
        json!({"type":"locp-verdict/1","digest":sha(document)?,"audience":ctx.audience,"nonce":ctx.nonce}),
    ))
}
