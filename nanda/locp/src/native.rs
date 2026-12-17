//! Native policy/challenge state lives inside P07's encrypted owner journal.
//! Each public mutation must run on a private copy in NativeGate::mutate.
use crate::{Context, PROFILE, Trust, sha, verify, verify_policy};
use nanda_action_gate::{
    MAX_INTEGER, Result, need,
    state::{Guard, Operation, Owner, Policy},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub policy: Value,
    pub signed_policy: Value,
    pub trust: Trust,
    pub expires_at: i64,
    pub max_fact_age: i64,
}
impl Config {
    fn validate(&self, owner: &Owner, now: i64) -> Result<()> {
        self.trust.validate()?;
        let day = chrono::DateTime::from_timestamp(now, 0)
            .ok_or("locp_time")?
            .date_naive();
        let policy = verify_policy(
            &self.policy,
            &self.signed_policy,
            &self.trust.authorities,
            day,
        )?;
        need(
            self.expires_at > now
                && self.expires_at <= owner.expires_at
                && (1..=300).contains(&self.max_fact_age),
            "locp_policy_limits",
        )?;
        for p in ["action.digest", "action.resource", "action.quantity"] {
            need(
                self.trust.required_attesters.contains_key(p),
                "locp_action_attesters",
            )?;
        }
        for condition in policy.conditions {
            need(
                self.trust.required_attesters.contains_key(&condition.field)
                    || self.trust.optional_attesters.contains_key(&condition.field),
                "locp_attester_scope",
            )?;
        }
        if let Some(review) = self
            .trust
            .required_attesters
            .get("review.approved")
            .or_else(|| self.trust.optional_attesters.get("review.approved"))
        {
            let observers = self
                .trust
                .required_attesters
                .iter()
                .filter(|(p, _)| p.starts_with("action."))
                .flat_map(|(_, names)| names.iter())
                .map(|n| &self.trust.attesters[n])
                .collect::<Vec<_>>();
            need(
                review
                    .iter()
                    .all(|n| !observers.contains(&&self.trust.attesters[n])),
                "locp_review_separation",
            )?;
        }
        Ok(())
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub document: Value,
    pub disclosures: Value,
    pub submitted_at: i64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub id: Uuid,
    pub operation_id: Uuid,
    pub subject: String,
    pub audience: String,
    pub nonce: String,
    pub policy_version: u64,
    pub action_policy_revision: u64,
    pub executor_epoch: u64,
    pub recovery_generation: u64,
    pub expires_at: i64,
    pub expected_facts: BTreeMap<String, Value>,
    pub snapshot: Config,
    pub submission: Option<Submission>,
    pub consumed_at: Option<i64>,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub version: u64,
    pub revoked: bool,
    pub active: Option<Config>,
    pub challenges: BTreeMap<Uuid, Challenge>,
}
impl Registry {
    pub fn read(owner: &Owner) -> Result<Self> {
        owner
            .extensions
            .get(PROFILE)
            .map(|v| serde_json::from_value(v.clone()).map_err(|_| "locp_journal"))
            .unwrap_or(Ok(Self::default()))
    }
    fn save(self, owner: &mut Owner) -> Result<()> {
        let value = serde_json::to_value(self).map_err(|_| "locp_journal")?;
        need(
            nanda_action_gate::canonical(&value)?.len() <= 2 * 1024 * 1024,
            "locp_journal_limit",
        )?;
        owner.extensions.insert(PROFILE.into(), value);
        owner.bump()
    }
    fn current(&self, owner: &Owner, now: i64) -> Result<&Config> {
        need(!self.revoked && !owner.recovery_hold, "locp_unavailable")?;
        let c = self.active.as_ref().ok_or("locp_unavailable")?;
        c.validate(owner, now)?;
        Ok(c)
    }
    pub fn set(owner: &mut Owner, config: Config, now: i64) -> Result<()> {
        config.validate(owner, now)?;
        need(!owner.recovery_hold, "locp_unavailable")?;
        let mut r = Self::read(owner)?;
        need(r.version < MAX_INTEGER, "counter_exhausted")?;
        r.version += 1;
        r.revoked = false;
        r.active = Some(config);
        r.save(owner)
    }
    pub fn revoke(owner: &mut Owner) -> Result<()> {
        let mut r = Self::read(owner)?;
        need(
            r.active.is_some() && r.version < MAX_INTEGER,
            "locp_unavailable",
        )?;
        r.version += 1;
        r.revoked = true;
        r.save(owner)
    }
    pub fn challenge(owner: &mut Owner, operation: Uuid, id: Uuid, now: i64) -> Result<Challenge> {
        let mut registry = Self::read(owner)?;
        let config = registry.current(owner, now)?.clone();
        let op = owner
            .operations
            .get(&operation)
            .ok_or("operation_missing")?;
        let p = owner.policies.get(&op.policy_id).ok_or("policy_missing")?;
        owner.live(p, now)?;
        need(
            op.state == "prepared"
                && op.policy_revision == p.revision
                && op.executor_epoch == p.terms.executor_epoch
                && op.recovery_generation == owner.recovery_generation
                && op.expires_at > now
                && p.terms.required_checks.iter().any(|c| c == "locp"),
            "locp_action_binding",
        )?;
        if let Some(held) = op.constraints.get("locp_challenge") {
            let held = serde_json::from_value(held.clone()).map_err(|_| "locp_journal")?;
            let challenge = registry
                .challenges
                .get(&held)
                .ok_or("locp_challenge_missing")?;
            need(challenge.consumed_at.is_none(), "locp_stale_challenge")?;
            let reusable = challenge.policy_version == registry.version
                && now < challenge.expires_at
                && (challenge.submission.is_none()
                    || (challenge
                        .submission
                        .as_ref()
                        .is_some_and(|s| s.document["outcome"] == "COMPLIANT")
                        && Self::check(owner, &registry, challenge, now).is_ok()));
            if reusable {
                return Ok(challenge.clone());
            }
        }
        need(
            registry.challenges.len() < 128
                && !id.is_nil()
                && !registry.challenges.contains_key(&id),
            "locp_challenge_limit",
        )?;
        let binding = json!({"owner":owner.owner_id,"tenant":owner.tenant_id,"operation":op.id,"agent":p.terms.agent_id,"request_digest":op.request_digest,"action_policy_revision":p.revision,"executor_epoch":op.executor_epoch,"recovery_generation":owner.recovery_generation,"locp_version":registry.version,"policy":sha(&config.policy)?});
        let challenge = Challenge {
            id,
            operation_id: operation,
            subject: p.terms.agent_id.to_string(),
            audience: format!(
                "nanda-action:{}",
                nanda_action_gate::digest(&nanda_action_gate::canonical(&binding)?)
            ),
            nonce: id.simple().to_string(),
            policy_version: registry.version,
            action_policy_revision: p.revision,
            executor_epoch: op.executor_epoch,
            recovery_generation: owner.recovery_generation,
            expires_at: op.expires_at.min(config.expires_at).min(now + 300),
            expected_facts: BTreeMap::from([
                ("action.digest".into(), json!(op.request_digest)),
                ("action.resource".into(), json!(op.request.resource)),
                ("action.quantity".into(), json!(op.request.quantity)),
            ]),
            snapshot: config,
            submission: None,
            consumed_at: None,
        };
        registry.challenges.insert(id, challenge.clone());
        owner
            .operations
            .get_mut(&operation)
            .ok_or("operation_missing")?
            .constraints
            .insert("locp_challenge".into(), json!(id));
        registry.save(owner)?;
        Ok(challenge)
    }
    fn check(owner: &Owner, r: &Self, c: &Challenge, now: i64) -> Result<Value> {
        let current = r.current(owner, now)?;
        need(
            c.policy_version == r.version && c.expires_at > now && c.consumed_at.is_none(),
            "locp_stale_challenge",
        )?;
        let op = owner
            .operations
            .get(&c.operation_id)
            .ok_or("operation_missing")?;
        let p = owner.policies.get(&op.policy_id).ok_or("policy_missing")?;
        need(
            op.state == "prepared"
                && op.constraints.get("locp_challenge") == Some(&json!(c.id))
                && c.action_policy_revision == p.revision
                && c.executor_epoch == p.terms.executor_epoch
                && c.recovery_generation == owner.recovery_generation
                && c.subject == p.terms.agent_id.to_string(),
            "locp_action_binding",
        )?;
        let sub = c.submission.as_ref().ok_or("locp_submission_missing")?;
        need(
            sub.document["policy"] == current.signed_policy,
            "locp_policy_binding",
        )?;
        let (facts, reference) = verify(
            &sub.document,
            &current.policy,
            &sub.disclosures,
            &current.trust,
            &Context {
                subject: &c.subject,
                audience: &c.audience,
                nonce: &c.nonce,
                now,
                max_fact_age: current.max_fact_age,
            },
        )?;
        need(
            c.expected_facts
                .iter()
                .all(|(path, v)| facts.get(path) == Some(v)),
            "locp_native_fact_mismatch",
        )?;
        need(
            facts.get("action.digest") == Some(&json!(op.request_digest))
                && facts.get("action.resource") == Some(&json!(op.request.resource))
                && facts.get("action.quantity") == Some(&json!(op.request.quantity)),
            "locp_native_fact_mismatch",
        )?;
        Ok(reference)
    }
    pub fn submit(
        owner: &mut Owner,
        id: Uuid,
        document: Value,
        disclosures: Value,
        now: i64,
    ) -> Result<Challenge> {
        let mut r = Self::read(owner)?;
        let mut c = r
            .challenges
            .get(&id)
            .ok_or("locp_challenge_missing")?
            .clone();
        if let Some(sub) = &c.submission {
            need(
                sub.document == document && sub.disclosures == disclosures,
                "locp_submission_conflict",
            )?;
            Self::check(owner, &r, &c, now)?;
            return Ok(c);
        }
        c.submission = Some(Submission {
            document,
            disclosures,
            submitted_at: now,
        });
        Self::check(owner, &r, &c, now)?;
        r.challenges.insert(id, c.clone());
        r.save(owner)?;
        Ok(c)
    }
}
/// Required named guard. Verified snapshots and nonce consumption are part of
/// the exact P07 owner claim transaction, so failed evidence persistence rolls
/// these changes back as well as the shared action allowance.
pub struct LocpGuard;
impl Guard for LocpGuard {
    fn name(&self) -> &'static str {
        "locp"
    }
    fn claim(
        &self,
        owner: &mut Owner,
        _: &Policy,
        op: &Operation,
        _: &Value,
        now: i64,
    ) -> Result<()> {
        let id = serde_json::from_value(
            op.constraints
                .get("locp_challenge")
                .ok_or("locp_challenge_missing")?
                .clone(),
        )
        .map_err(|_| "locp_journal")?;
        let mut r = Registry::read(owner)?;
        let c = r.challenges.get(&id).ok_or("locp_challenge_missing")?;
        need(c.operation_id == op.id, "locp_action_binding")?;
        let reference = Registry::check(owner, &r, c, now)?;
        need(
            c.submission
                .as_ref()
                .is_some_and(|s| s.document["outcome"] == "COMPLIANT"),
            "locp_not_compliant",
        )?;
        r.challenges
            .get_mut(&id)
            .ok_or("locp_challenge_missing")?
            .consumed_at = Some(now);
        owner
            .operations
            .get_mut(&op.id)
            .ok_or("operation_missing")?
            .constraints
            .insert("locp_evidence".into(), reference);
        r.save(owner)
    }
}
