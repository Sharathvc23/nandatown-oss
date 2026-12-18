//! Bounded owner transitions. The native server runs each mutation on a private
//! copy under one durable owner-row lock, committing it only on success.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sm_signing::Signer;
use uuid::Uuid;

use crate::provider::{FenceContext, Profile};
use crate::{MAX_INTEGER, PROFILE, Result, canonical, digest, evidence, label, need, occurrence};

pub const MAX_OPERATIONS: usize = 1024;
pub const MAX_DECISIONS: usize = 4096;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub policy_id: Uuid,
    pub job_id: Uuid,
    pub agent_id: Uuid,
    pub connector_id: Uuid,
    pub flow_id: String,
    pub tool: String,
    pub resources: Vec<String>,
    pub max_actions: u64,
    pub expires_at: i64,
    pub executor_epoch: u64,
    #[serde(default)]
    pub required_checks: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub terms: Terms,
    pub revision: u64,
    pub spent: u64,
    pub active: bool,
    pub retired_epoch: u64,
    pub profile: Profile,
    pub last_receipt_sequence: u64,
    pub last_receipt_digest: Option<String>,
    pub fence_receipt: Option<Value>,
    pub fence_signature: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub resource: String,
    pub quantity: u64,
}

impl Request {
    pub fn validate(&self) -> Result<()> {
        need(
            label(&self.resource) && self.quantity == 1,
            "single_unit_request",
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub id: Uuid,
    pub policy_id: Uuid,
    pub policy_revision: u64,
    pub request: Request,
    pub request_digest: String,
    pub occurrence_key: String,
    pub executor_epoch: u64,
    pub recovery_generation: u64,
    pub expires_at: i64,
    pub state: String,
    pub response: Option<Value>,
    /// Extension references are installed only by native authenticated routes,
    /// never copied from offered MCP arguments.
    #[serde(default)]
    pub constraints: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub format: String,
    pub owner_id: Uuid,
    pub tenant_id: Uuid,
    pub revision: u64,
    pub recovery_generation: u64,
    pub recovery_hold: bool,
    pub signing_public: String,
    pub max_actions: u64,
    pub spent: u64,
    pub expires_at: i64,
    pub policies: BTreeMap<Uuid, Policy>,
    pub operations: BTreeMap<Uuid, Operation>,
    pub decisions: Vec<Value>,
    pub head: Option<String>,
    /// NANDA feature modules retain typed policy/nonce/lineage records here so
    /// they share the exact owner claim transaction. No client-selected code.
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

/// Missing required guard names fail closed. Guards are trusted native code,
/// receive only authenticated context, and must perform no I/O.
pub trait Guard: Send + Sync {
    fn name(&self) -> &'static str;
    fn claim(
        &self,
        owner: &mut Owner,
        policy: &Policy,
        operation: &Operation,
        metadata: &Value,
        now: i64,
    ) -> Result<()>;
    fn claim_bound(
        &self,
        owner: &mut Owner,
        policy: &Policy,
        operation: &Operation,
        metadata: &Value,
        _call: &crate::Call,
        now: i64,
    ) -> Result<()> {
        self.claim(owner, policy, operation, metadata, now)
    }
    fn replay(
        &self,
        _owner: &Owner,
        _policy: &Policy,
        _operation: &Operation,
        _metadata: &Value,
        _call: &crate::Call,
        _now: i64,
    ) -> Result<()> {
        Ok(())
    }
}

impl Owner {
    pub fn new(
        owner: Uuid,
        tenant: Uuid,
        signer: &dyn Signer,
        max: u64,
        expires: i64,
        now: i64,
    ) -> Result<Self> {
        need(
            max > 0 && max <= 100_000 && expires > now && now >= 0 && expires <= MAX_INTEGER as i64,
            "owner_limits",
        )?;
        let public = signer.public_key_bytes();
        sm_signing::verifier_for_key(sm_signing::SigAlg::Ed25519, &public)
            .map_err(|_| "signing_key")?;
        Ok(Self {
            format: PROFILE.into(),
            owner_id: owner,
            tenant_id: tenant,
            revision: 1,
            recovery_generation: 1,
            recovery_hold: false,
            signing_public: hex::encode(public),
            max_actions: max,
            spent: 0,
            expires_at: expires,
            policies: BTreeMap::new(),
            operations: BTreeMap::new(),
            decisions: Vec::new(),
            head: None,
            extensions: BTreeMap::new(),
        })
    }

    pub fn check(&self, owner: Uuid, tenant: Uuid, signer: &dyn Signer) -> Result<()> {
        need(
            self.format == PROFILE
                && self.owner_id == owner
                && self.tenant_id == tenant
                && self.signing_public == hex::encode(signer.public_key_bytes())
                && self.revision > 0
                && self.recovery_generation > 0
                && self.recovery_generation <= MAX_INTEGER
                && self.policies.len() <= 128
                && self.operations.len() <= MAX_OPERATIONS
                && self.decisions.len() <= MAX_DECISIONS
                && self.spent <= MAX_INTEGER,
            "owner_binding",
        )
    }

    pub fn bump(&mut self) -> Result<()> {
        need(self.revision < MAX_INTEGER, "counter_exhausted")?;
        self.revision += 1;
        Ok(())
    }

    pub fn put_policy(&mut self, terms: Terms, profile: Profile, now: i64) -> Result<()> {
        profile.validate()?;
        need(
            !self.recovery_hold && now < self.expires_at,
            "owner_held_or_expired",
        )?;
        need(
            label(&terms.tool)
                && label(&terms.flow_id)
                && !terms.resources.is_empty()
                && terms.resources.len() <= 32
                && terms.resources.iter().all(|r| label(r))
                && terms.resources.iter().collect::<BTreeSet<_>>().len() == terms.resources.len()
                && terms.max_actions > 0
                && terms.max_actions <= self.max_actions
                && terms.expires_at > now
                && terms.expires_at <= self.expires_at
                && terms.executor_epoch > 0
                && terms.executor_epoch < MAX_INTEGER
                && terms.required_checks.len() <= 8
                && terms.required_checks.iter().all(|v| label(v))
                && terms.required_checks.iter().collect::<BTreeSet<_>>().len()
                    == terms.required_checks.len(),
            "policy_limits",
        )?;
        need(
            self.policies.contains_key(&terms.policy_id) || self.policies.len() < 128,
            "policy_limit",
        )?;
        need(
            self.policies
                .iter()
                .all(|(id, p)| *id == terms.policy_id || p.terms.job_id != terms.job_id),
            "job_policy_conflict",
        )?;
        let p = if let Some(old) = self.policies.get(&terms.policy_id) {
            need(
                old.terms.job_id == terms.job_id
                    && old.terms.connector_id == terms.connector_id
                    && old.terms.tool == terms.tool
                    && old.profile == profile,
                "policy_identity_changed",
            )?;
            let same_epoch = old.terms.executor_epoch == terms.executor_epoch;
            need(
                same_epoch || terms.executor_epoch == old.terms.executor_epoch + 1,
                "policy_epoch",
            )?;
            need(
                !same_epoch
                    || (old.terms.agent_id == terms.agent_id && old.terms.flow_id == terms.flow_id),
                "replacement_requires_new_epoch",
            )?;
            need(old.revision < MAX_INTEGER, "counter_exhausted")?;
            Policy {
                terms,
                revision: old.revision + 1,
                spent: old.spent,
                active: same_epoch && old.active,
                retired_epoch: if same_epoch {
                    old.retired_epoch
                } else {
                    old.terms.executor_epoch
                },
                profile,
                last_receipt_sequence: old.last_receipt_sequence,
                last_receipt_digest: old.last_receipt_digest.clone(),
                fence_receipt: old.fence_receipt.clone(),
                fence_signature: old.fence_signature.clone(),
            }
        } else {
            need(terms.executor_epoch == 1, "policy_epoch")?;
            Policy {
                terms,
                revision: 1,
                spent: 0,
                active: false,
                retired_epoch: 0,
                profile,
                last_receipt_sequence: 0,
                last_receipt_digest: None,
                fence_receipt: None,
                fence_signature: None,
            }
        };
        self.policies.insert(p.terms.policy_id, p);
        self.bump()
    }

    pub fn prepare(
        &mut self,
        id: Uuid,
        policy_id: Uuid,
        request: Request,
        expires: i64,
        now: i64,
    ) -> Result<bool> {
        request.validate()?;
        let p = self.policies.get(&policy_id).ok_or("policy_missing")?;
        self.live(p, now)?;
        need(
            expires > now
                && expires <= p.terms.expires_at
                && p.terms.resources.contains(&request.resource),
            "request_scope",
        )?;
        let request_digest = digest(&canonical(
            &serde_json::to_value(&request).map_err(|_| "request_shape")?,
        )?);
        if let Some(old) = self.operations.get(&id) {
            need(
                old.policy_id == policy_id
                    && old.request == request
                    && old.expires_at == expires
                    && old.policy_revision == p.revision,
                "idempotency_conflict",
            )?;
            return Ok(false);
        }
        need(self.operations.len() < MAX_OPERATIONS, "operation_limit")?;
        let occurrence_key = occurrence(
            &self.owner_id.to_string(),
            &self.tenant_id.to_string(),
            &p.terms.job_id.to_string(),
            &id.to_string(),
        )?;
        self.operations.insert(
            id,
            Operation {
                id,
                policy_id,
                policy_revision: p.revision,
                request,
                request_digest,
                occurrence_key,
                executor_epoch: p.terms.executor_epoch,
                recovery_generation: self.recovery_generation,
                expires_at: expires,
                state: "prepared".into(),
                response: None,
                constraints: BTreeMap::new(),
            },
        );
        self.bump()?;
        Ok(true)
    }

    pub fn live(&self, p: &Policy, now: i64) -> Result<()> {
        need(
            !self.recovery_hold && now >= 0 && now < self.expires_at,
            "owner_held_or_expired",
        )?;
        need(
            p.active && !p.terms.revoked && now < p.terms.expires_at,
            "policy_inactive_or_expired",
        )
    }

    pub fn decision(
        &mut self,
        signer: &dyn Signer,
        op: Uuid,
        policy: Uuid,
        outcome: &str,
        params: Value,
        now: i64,
    ) -> Result<()> {
        need(self.decisions.len() < MAX_DECISIONS, "evidence_capacity")?;
        let signed = evidence::issue(
            signer,
            evidence::Statement {
                actor: &self.owner_id.to_string(),
                operation: &op.to_string(),
                params,
                policy: &policy.to_string(),
                outcome,
                previous: self.head.as_deref(),
                at: now,
            },
        )?;
        self.head = Some(digest(&evidence::ascii_json(&signed)?));
        self.decisions.push(signed);
        Ok(())
    }

    /// Validate and issue one fresh claim. The caller persists this mutation
    /// before it receives a Permit. Replaying claimed operations has no effect.
    pub fn claim(
        &mut self,
        signer: &dyn Signer,
        call: &crate::Call,
        id: Uuid,
        metadata: &Value,
        guards: &[std::sync::Arc<dyn Guard>],
        now: i64,
    ) -> Result<Option<Value>> {
        need(call.owner == self.owner_id, "owner_mismatch")?;
        let op = self.operations.get(&id).ok_or("operation_missing")?.clone();
        let p = self
            .policies
            .get(&op.policy_id)
            .ok_or("policy_missing")?
            .clone();
        self.live(&p, now)?;
        need(
            call.agent == p.terms.agent_id
                && call.endpoint == p.profile.endpoint
                && call.connector == p.terms.connector_id
                && call.tool == p.terms.tool
                && call.flow.as_deref() == Some(p.terms.flow_id.as_str()),
            "native_action_context",
        )?;
        let expected = serde_json::to_value(&op.request).map_err(|_| "request_shape")?;
        need(
            call.arguments == expected && digest(&canonical(&call.arguments)?) == op.request_digest,
            "request_substitution",
        )?;
        if op.state != "prepared" {
            for name in &p.terms.required_checks {
                let guard = guards
                    .iter()
                    .find(|g| g.name() == name)
                    .ok_or("required_guard_unavailable")?;
                guard.replay(self, &p, &op, metadata, call, now)?;
            }
            return Ok(None);
        }
        need(
            op.expires_at > now
                && op.executor_epoch == p.terms.executor_epoch
                && op.recovery_generation == self.recovery_generation
                && op.policy_revision == p.revision,
            "stale_action",
        )?;
        need(
            self.spent < self.max_actions && p.spent < p.terms.max_actions,
            "action_budget_exhausted",
        )?;
        let mut available = BTreeSet::new();
        for g in guards {
            need(available.insert(g.name()), "duplicate_guard")?;
        }
        for name in &p.terms.required_checks {
            let guard = guards
                .iter()
                .find(|g| g.name() == name)
                .ok_or("required_guard_unavailable")?;
            guard.claim_bound(self, &p, &op, metadata, call, now)?;
        }
        let mut params = json!({"format":PROFILE,"occurrence_key":op.occurrence_key,
            "request_digest":op.request_digest,"profile_digest":p.profile.profile_digest,"agent_id":call.agent,
            "connector_id":call.connector,"flow_id":p.terms.flow_id,"executor_epoch":op.executor_epoch,
            "recovery_generation":op.recovery_generation,"policy_revision":p.revision});
        if let Some(reference) = self
            .operations
            .get(&id)
            .and_then(|op| op.constraints.get("locp_evidence"))
        {
            params["stellarminds.ai.evidence"] = reference.clone();
        }
        if let Some(reference) = self
            .operations
            .get(&id)
            .and_then(|op| op.constraints.get("delegation_evidence"))
        {
            params["nanda.delegation"] = reference.clone();
        }
        if let Some(reference) = self
            .operations
            .get(&id)
            .and_then(|op| op.constraints.get("earned_scope_evidence"))
        {
            params["nanda.earned-scope"] = reference.clone();
        }
        self.decision(signer, id, op.policy_id, "authorized", params, now)?;
        self.spent += 1;
        self.policies
            .get_mut(&op.policy_id)
            .ok_or("policy_missing")?
            .spent += 1;
        self.operations
            .get_mut(&id)
            .ok_or("operation_missing")?
            .state = "unknown".into();
        self.bump()?;
        Ok(Some(
            json!({"owner_id":self.owner_id,"tenant_id":self.tenant_id,"job_id":p.terms.job_id,
            "operation_id":id,"occurrence_key":op.occurrence_key,"request":op.request,"request_digest":op.request_digest,
            "executor_epoch":op.executor_epoch,"recovery_generation":op.recovery_generation,
            "provider_profile_id":p.profile.profile_id,"environment_id":p.profile.environment_id}),
        ))
    }

    pub fn retain(&mut self, id: Uuid, response: Option<Value>) -> Result<()> {
        let op = self.operations.get_mut(&id).ok_or("operation_missing")?;
        need(op.state != "prepared", "operation_not_claimed")?;
        if op.response.is_none()
            && let Some(response) = response
        {
            need(
                canonical(&response)?.len() <= crate::MAX_BYTES,
                "response_limit",
            )?;
            op.response = Some(response);
            self.bump()?;
        }
        // A JSON-RPC success is retained as a provider assertion, not invented
        // signed admission/fence evidence. Unknown remains unknown here.
        Ok(())
    }

    pub fn adopt(&mut self, policy_id: Uuid, receipt: Value, signature: String) -> Result<()> {
        let p = self
            .policies
            .get(&policy_id)
            .ok_or("policy_missing")?
            .clone();
        let entries = crate::provider::fence(
            &receipt,
            &signature,
            &p.profile,
            &FenceContext {
                owner: &self.owner_id.to_string(),
                tenant: &self.tenant_id.to_string(),
                job: &p.terms.job_id.to_string(),
                epoch: p.terms.executor_epoch,
                generation: self.recovery_generation,
                retired_epoch: p.retired_epoch,
                previous_sequence: p.last_receipt_sequence,
                previous_digest: p.last_receipt_digest.as_deref(),
            },
        )?;
        let mut admitted = BTreeMap::new();
        for e in entries {
            let id = Uuid::parse_str(&e.operation_id).map_err(|_| "fence_operation")?;
            let op = self
                .operations
                .get(&id)
                .ok_or("untracked_provider_operation")?;
            need(
                op.policy_id == policy_id
                    && op.occurrence_key == e.occurrence_key
                    && op.executor_epoch == e.admitted_executor_epoch
                    && op.state != "prepared",
                "fence_operation",
            )?;
            need(
                e.admission != "admitted" || e.native_status == "reserved",
                "unsupported_provider_status",
            )?;
            admitted.insert(id, e.admission);
        }
        for op in self
            .operations
            .values_mut()
            .filter(|op| op.policy_id == policy_id && op.executor_epoch <= p.retired_epoch)
        {
            if op.state == "prepared" {
                op.state = "retired".into();
            } else {
                let status = if admitted.get(&op.id).is_some_and(|v| v == "admitted") {
                    "applied"
                } else {
                    "failed_no_effect"
                };
                need(
                    !matches!(op.state.as_str(), "applied" | "failed_no_effect")
                        || op.state == status,
                    "conflicting_provider_receipt",
                )?;
                op.state = status.into();
            }
        }
        let p = self.policies.get_mut(&policy_id).ok_or("policy_missing")?;
        p.last_receipt_sequence = receipt["provider_sequence"]
            .as_u64()
            .ok_or("fence_sequence")?;
        p.last_receipt_digest = receipt["receipt_digest"].as_str().map(str::to_owned);
        p.fence_receipt = Some(receipt);
        p.fence_signature = Some(signature);
        p.active = true;
        self.bump()
    }

    pub fn begin_recovery(&mut self) -> Result<()> {
        need(self.recovery_generation < MAX_INTEGER, "counter_exhausted")?;
        self.recovery_hold = true;
        self.recovery_generation += 1;
        for p in self.policies.values_mut() {
            need(
                p.terms.executor_epoch < MAX_INTEGER && p.revision < MAX_INTEGER,
                "counter_exhausted",
            )?;
            p.retired_epoch = p.terms.executor_epoch;
            p.terms.executor_epoch += 1;
            p.revision += 1;
            p.active = false;
        }
        self.bump()
    }

    pub fn finish_recovery(&mut self) -> Result<()> {
        need(
            self.recovery_hold && self.policies.values().all(|p| p.active),
            "recovery_fences_missing",
        )?;
        self.recovery_hold = false;
        self.bump()
    }
}
