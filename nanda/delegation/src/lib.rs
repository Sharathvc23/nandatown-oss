//! Native versioned adaptation of Town/ACT bounded delegation. These native
//! formats are distinct from original towns.* proofs and native renderer JWTs.
#![forbid(unsafe_code)]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nanda_action_gate::{
    Call, MAX_INTEGER, Result, canonical, digest, label, need,
    state::{Guard, Operation, Owner, Policy, Request, Terms},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, verifier_for_key};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const PROFILE: &str = "nanda.delegation/1";
pub const DELEGATION: &str = "nanda.agent-delegation/1";
pub const PROOF: &str = "nanda.request-proof/1";
pub const RECEIPT: &str = "nanda.delegation-receipt/1";
fn token(v: &str) -> bool {
    (16..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn public(v: &str) -> Result<Vec<u8>> {
    need(v.len() == 64, "delegation_key")?;
    let bytes = hex::decode(v).map_err(|_| "delegation_key")?;
    need(
        bytes.len() == 32 && hex::encode(&bytes) == v,
        "delegation_key",
    )?;
    verifier_for_key(SigAlg::Ed25519, &bytes).map_err(|_| "delegation_key")?;
    Ok(bytes)
}
fn message(purpose: &str, body: &Value) -> Result<Vec<u8>> {
    need(
        label(purpose) && purpose.len() <= 64,
        "delegation_signature_domain",
    )?;
    let mut bytes = purpose.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend(canonical(body)?);
    need(bytes.len() <= 131_072, "delegation_input_limit")?;
    Ok(bytes)
}
fn unb64(v: &str, len: usize) -> Result<Vec<u8>> {
    need(
        v.len() == len.saturating_mul(8).div_ceil(6),
        "delegation_encoding",
    )?;
    let bytes = URL_SAFE_NO_PAD
        .decode(v)
        .map_err(|_| "delegation_encoding")?;
    need(
        bytes.len() == len && URL_SAFE_NO_PAD.encode(&bytes) == v,
        "delegation_encoding",
    )?;
    Ok(bytes)
}
pub fn verify_signature(purpose: &str, body: &Value, signature: &str, key: &str) -> Result<()> {
    let verifier =
        verifier_for_key(SigAlg::Ed25519, &public(key)?).map_err(|_| "delegation_key")?;
    need(
        verifier.verify(&message(purpose, body)?, &unb64(signature, 64)?),
        "delegation_signature",
    )
}
pub fn sign(purpose: &str, body: &Value, signer: &dyn Signer) -> Result<String> {
    let signed = URL_SAFE_NO_PAD.encode(
        signer
            .sign(&message(purpose, body)?)
            .map_err(|_| "delegation_signer")?,
    );
    verify_signature(
        purpose,
        body,
        &signed,
        &hex::encode(signer.public_key_bytes()),
    )?;
    Ok(signed)
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub body: Value,
    pub signature: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Holder {
    pub agent_id: Uuid,
    pub public_key: String,
    pub revision: u64,
    pub expires_at: i64,
    pub revoked: bool,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub resources: Vec<String>,
    pub actions: Vec<String>,
}
impl Scope {
    fn check(&self, limit: usize) -> Result<()> {
        need(
            !self.resources.is_empty()
                && self.resources.len() <= limit
                && self.resources.iter().all(|r| label(r))
                && self.resources.iter().collect::<BTreeSet<_>>().len() == self.resources.len()
                && self.actions == ["reservation:create"],
            "delegation_scope",
        )
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub title: String,
    pub reservation_request: Request,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    pub format: String,
    pub owner_id: Uuid,
    pub tenant_id: Uuid,
    pub parent_policy_id: Uuid,
    pub parent_agent_id: Uuid,
    pub parent_key_revision: u64,
    pub parent_epoch: u64,
    pub parent_policy_revision: u64,
    pub child_policy_id: Uuid,
    pub child_job_id: Uuid,
    pub child_agent_id: Uuid,
    pub child_key_revision: u64,
    pub flow_id: String,
    pub scope: Scope,
    pub task: Task,
    pub issued_at: i64,
    pub expires_at: i64,
    pub recovery_generation: u64,
    pub nonce: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub delegation: Signed,
    pub digest: String,
    pub child_policy_id: Uuid,
    pub operation_id: Uuid,
    pub phase: String,
    pub depth: usize,
    pub child_policy_revision: u64,
    pub child_epoch: u64,
    pub proposal_receipt: Signed,
    pub activation_receipt: Option<Signed>,
    pub withdrawal_receipt: Option<Signed>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_depth: usize,
    pub max_lifetime: i64,
    pub max_resources: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 5,
            max_lifetime: 3600,
            max_resources: 32,
        }
    }
}
impl Limits {
    fn check(&self) -> Result<()> {
        need(
            (1..=5).contains(&self.max_depth)
                && (1..=3600).contains(&self.max_lifetime)
                && (1..=32).contains(&self.max_resources),
            "delegation_limits",
        )
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UsedProof {
    pub operation_id: Uuid,
    pub digest: String,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub limits: Limits,
    pub holders: BTreeMap<Uuid, Holder>,
    pub proposals: BTreeMap<Uuid, Proposal>,
    pub nonces: BTreeMap<String, String>,
    pub proofs: BTreeMap<String, UsedProof>,
}
impl Registry {
    pub fn read(owner: &Owner) -> Result<Self> {
        owner
            .extensions
            .get(PROFILE)
            .map(|v| serde_json::from_value(v.clone()).map_err(|_| "delegation_journal"))
            .unwrap_or(Ok(Self::default()))
    }
    fn save(self, owner: &mut Owner) -> Result<()> {
        let value = serde_json::to_value(self).map_err(|_| "delegation_journal")?;
        need(
            canonical(&value)?.len() <= 2 * 1024 * 1024,
            "delegation_journal_limit",
        )?;
        owner.extensions.insert(PROFILE.into(), value);
        owner.bump()
    }
    pub fn set_limits(owner: &mut Owner, limits: Limits) -> Result<()> {
        limits.check()?;
        let mut r = Self::read(owner)?;
        r.limits = limits;
        r.save(owner)
    }
    /// Native adapter verifies this agent belongs to the authenticated owner.
    pub fn holder(
        owner: &mut Owner,
        agent: Uuid,
        key: String,
        expires: i64,
        revoked: bool,
        now: i64,
    ) -> Result<Holder> {
        need(
            !agent.is_nil() && expires > now && expires <= owner.expires_at,
            "delegation_holder_limits",
        )?;
        public(&key)?;
        let mut r = Self::read(owner)?;
        need(
            r.holders.contains_key(&agent) || r.holders.len() < 64,
            "delegation_holder_limit",
        )?;
        if let Some(held) = r.holders.get(&agent)
            && held.public_key == key
            && held.expires_at == expires
            && held.revoked == revoked
        {
            return Ok(held.clone());
        }
        let revision = r
            .holders
            .get(&agent)
            .map(|h| h.revision.checked_add(1).ok_or("counter_exhausted"))
            .transpose()?
            .unwrap_or(1);
        need(revision <= MAX_INTEGER, "counter_exhausted")?;
        let holder = Holder {
            agent_id: agent,
            public_key: key,
            revision,
            expires_at: expires,
            revoked,
        };
        r.holders.insert(agent, holder.clone());
        r.save(owner)?;
        Ok(holder)
    }
    fn pin(&self, agent: Uuid, version: u64, now: i64) -> Result<&Holder> {
        let h = self
            .holders
            .get(&agent)
            .ok_or("delegation_holder_missing")?;
        need(
            h.agent_id == agent && !h.revoked && h.revision == version && h.expires_at > now,
            "delegation_holder_revoked",
        )?;
        public(&h.public_key)?;
        Ok(h)
    }
    fn body(proposal: &Proposal) -> Result<Delegation> {
        serde_json::from_value(proposal.delegation.body.clone()).map_err(|_| "delegation_journal")
    }
    fn terms(&self, owner: &Owner, t: &Delegation, now: i64) -> Result<()> {
        self.limits.check()?;
        need(
            t.format == DELEGATION
                && t.owner_id == owner.owner_id
                && t.tenant_id == owner.tenant_id
                && t.recovery_generation == owner.recovery_generation,
            "delegation_binding",
        )?;
        need(
            t.parent_agent_id != t.child_agent_id
                && !t.child_policy_id.is_nil()
                && !t.child_job_id.is_nil()
                && token(&t.nonce)
                && label(&t.flow_id)
                && !t.task.title.is_empty()
                && t.task.title.len() <= 512,
            "delegation_fields",
        )?;
        need(
            t.issued_at >= 0
                && t.issued_at <= now + 60
                && t.expires_at > now
                && t.expires_at > t.issued_at
                && t.expires_at - t.issued_at <= self.limits.max_lifetime,
            "delegation_expiry",
        )?;
        t.scope.check(self.limits.max_resources)?;
        t.task.reservation_request.validate()?;
        let parent = owner
            .policies
            .get(&t.parent_policy_id)
            .ok_or("delegation_parent_missing")?;
        owner.live(parent, now)?;
        let ph = self.pin(t.parent_agent_id, t.parent_key_revision, now)?;
        let ch = self.pin(t.child_agent_id, t.child_key_revision, now)?;
        need(
            parent.terms.agent_id == t.parent_agent_id
                && parent.terms.executor_epoch == t.parent_epoch
                && parent.revision == t.parent_policy_revision
                && parent.terms.flow_id == t.flow_id
                && t.scope
                    .resources
                    .iter()
                    .all(|s| parent.terms.resources.contains(s))
                && t.scope
                    .resources
                    .contains(&t.task.reservation_request.resource)
                && t.expires_at <= parent.terms.expires_at
                && t.expires_at <= ph.expires_at
                && t.expires_at <= ch.expires_at,
            "delegation_parent_scope",
        )
    }
    /// Full live lineage, including current key versions and every ancestor.
    /// Only owner activation may temporarily accept an inactive leaf.
    fn chain(&self, owner: &Owner, leaf: Uuid, now: i64, activating: bool) -> Result<Vec<Uuid>> {
        self.limits.check()?;
        let mut current = leaf;
        let mut seen = BTreeSet::new();
        let mut result = Vec::new();
        while let Some(node) = self.proposals.get(&current) {
            need(
                seen.insert(current) && result.len() < self.limits.max_depth,
                "delegation_depth_or_cycle",
            )?;
            need(
                node.phase == "active"
                    || (activating && current == leaf && node.phase == "proposed"),
                "delegation_inactive",
            )?;
            let t = Self::body(node)?;
            self.terms(owner, &t, now)?;
            verify_signature(
                DELEGATION,
                &node.delegation.body,
                &node.delegation.signature,
                &self
                    .pin(t.parent_agent_id, t.parent_key_revision, now)?
                    .public_key,
            )?;
            need(
                digest(&canonical(&node.delegation.body)?) == node.digest
                    && node.child_policy_id == current
                    && t.child_policy_id == current
                    && node.operation_id == operation_id(&node.delegation.body)?,
                "delegation_journal",
            )?;
            let child = owner
                .policies
                .get(&current)
                .ok_or("delegation_child_missing")?;
            owner.live(child, now)?;
            need(
                child.revision == node.child_policy_revision
                    && child.terms.executor_epoch == node.child_epoch
                    && child.terms.agent_id == t.child_agent_id
                    && child.terms.job_id == t.child_job_id
                    && child.terms.flow_id == t.flow_id
                    && child.terms.expires_at == t.expires_at
                    && child.terms.resources == t.scope.resources
                    && child
                        .terms
                        .required_checks
                        .iter()
                        .any(|s| s == "delegation"),
                "delegation_child_binding",
            )?;
            result.push(current);
            current = t.parent_policy_id;
        }
        let root = owner
            .policies
            .get(&current)
            .ok_or("delegation_parent_missing")?;
        owner.live(root, now)?;
        result.push(current);
        for (index, id) in result.iter().take(result.len() - 1).enumerate() {
            need(
                self.proposals[id].depth == result.len() - 1 - index,
                "delegation_depth",
            )?;
        }
        Ok(result)
    }
    /// Native SQL adapter rechecks every lineage agent's current ownership,
    /// non-deletion and participation in the verified flow under row locks.
    pub fn agents_for_claim(owner: &Owner, operation: Uuid, now: i64) -> Result<Vec<Uuid>> {
        let op = owner
            .operations
            .get(&operation)
            .ok_or("operation_missing")?;
        let p = owner.policies.get(&op.policy_id).ok_or("policy_missing")?;
        let r = Self::read(owner)?;
        let chain = if r.proposals.contains_key(&op.policy_id) {
            r.chain(owner, op.policy_id, now, false)?
        } else {
            vec![op.policy_id]
        };
        let mut ids = BTreeSet::new();
        ids.insert(p.terms.agent_id);
        for id in chain {
            ids.insert(
                owner
                    .policies
                    .get(&id)
                    .ok_or("policy_missing")?
                    .terms
                    .agent_id,
            );
        }
        Ok(ids.into_iter().collect())
    }
    fn receipt(
        signer: &dyn Signer,
        owner: &Owner,
        node: &Proposal,
        phase: &str,
        now: i64,
    ) -> Result<Signed> {
        let body = json!({"format":RECEIPT,"owner_id":owner.owner_id,"tenant_id":owner.tenant_id,"child_policy_id":node.child_policy_id,"operation_id":node.operation_id,"delegation_digest":node.digest,"depth":node.depth,"phase":phase,"accepted_at":now,"recovery_generation":owner.recovery_generation,"execution_authorized":false,"fresh_claim_requires_holder_proof":true});
        Ok(Signed {
            signature: sign(RECEIPT, &body, signer)?,
            body,
        })
    }
    pub fn propose(
        owner: &mut Owner,
        signed: Signed,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<Proposal> {
        let t: Delegation =
            serde_json::from_value(signed.body.clone()).map_err(|_| "delegation_shape")?;
        need(
            serde_json::to_value(&t).map_err(|_| "delegation_shape")? == signed.body,
            "delegation_canonical_fields",
        )?;
        let mut r = Self::read(owner)?;
        verify_signature(
            DELEGATION,
            &signed.body,
            &signed.signature,
            &r.pin(t.parent_agent_id, t.parent_key_revision, now)?
                .public_key,
        )?;
        r.terms(owner, &t, now)?;
        let digest = digest(&canonical(&signed.body)?);
        if let Some(old) = r.nonces.get(&t.nonce) {
            need(old == &digest, "delegation_nonce_conflict")?;
            return r
                .proposals
                .get(&t.child_policy_id)
                .cloned()
                .ok_or("delegation_journal");
        }
        need(
            r.proposals.len() < 64
                && r.nonces.len() < 64
                && !owner.policies.contains_key(&t.child_policy_id),
            "delegation_proposal_limit",
        )?;
        let parent = owner
            .policies
            .get(&t.parent_policy_id)
            .ok_or("delegation_parent_missing")?
            .clone();
        if let Some(parent_node) = r.proposals.get(&t.parent_policy_id) {
            need(
                Self::body(parent_node)?.task.reservation_request == t.task.reservation_request,
                "delegation_task_binding",
            )?;
        }
        let depth = r.chain(owner, t.parent_policy_id, now, false)?.len();
        need(depth <= r.limits.max_depth, "delegation_depth")?;
        let mut checks = parent.terms.required_checks.clone();
        if !checks.iter().any(|s| s == "delegation") {
            checks.push("delegation".into());
        }
        let operation_id = operation_id(&signed.body)?;
        need(
            !owner.operations.contains_key(&operation_id),
            "delegation_operation_conflict",
        )?;
        owner.put_policy(
            Terms {
                policy_id: t.child_policy_id,
                job_id: t.child_job_id,
                agent_id: t.child_agent_id,
                connector_id: parent.terms.connector_id,
                flow_id: t.flow_id,
                tool: parent.terms.tool,
                resources: t.scope.resources,
                max_actions: 1,
                expires_at: t.expires_at,
                executor_epoch: 1,
                required_checks: checks,
                revoked: false,
            },
            parent.profile,
            now,
        )?;
        let empty = Signed {
            body: Value::Null,
            signature: String::new(),
        };
        let mut node = Proposal {
            delegation: signed,
            digest: digest.clone(),
            child_policy_id: t.child_policy_id,
            operation_id,
            phase: "proposed".into(),
            depth,
            child_policy_revision: 1,
            child_epoch: 1,
            proposal_receipt: empty,
            activation_receipt: None,
            withdrawal_receipt: None,
        };
        node.proposal_receipt = Self::receipt(signer, owner, &node, "proposed", now)?;
        r.nonces.insert(t.nonce, digest);
        r.proposals.insert(node.child_policy_id, node.clone());
        r.save(owner)?;
        Ok(node)
    }
    pub fn activate(
        owner: &mut Owner,
        id: Uuid,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<Proposal> {
        let mut r = Self::read(owner)?;
        r.chain(owner, id, now, true)?;
        let mut node = r
            .proposals
            .get(&id)
            .ok_or("delegation_child_missing")?
            .clone();
        need(
            node.phase == "proposed" || node.phase == "active",
            "delegation_inactive",
        )?;
        if node.phase == "active" {
            return Ok(node);
        }
        let task = Self::body(&node)?;
        owner.prepare(
            node.operation_id,
            id,
            task.task.reservation_request,
            task.expires_at,
            now,
        )?;
        node.activation_receipt = Some(Self::receipt(signer, owner, &node, "activated", now)?);
        node.phase = "active".into();
        r.proposals.insert(id, node.clone());
        r.save(owner)?;
        Ok(node)
    }
    pub fn withdraw(
        owner: &mut Owner,
        id: Uuid,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<Proposal> {
        let mut r = Self::read(owner)?;
        let mut node = r
            .proposals
            .get(&id)
            .ok_or("delegation_child_missing")?
            .clone();
        if node.phase == "revoked" {
            return Ok(node);
        }
        node.withdrawal_receipt = Some(Self::receipt(signer, owner, &node, "revoked", now)?);
        node.phase = "revoked".into();
        r.proposals.insert(id, node.clone());
        r.save(owner)?;
        Ok(node)
    }
}

/// Stable server-assigned UUIDv8 for a signed child task, not a transport ID.
pub fn operation_id(body: &Value) -> Result<Uuid> {
    let bytes = message("nanda.child-operation/1", body)?;
    let digest = hex::decode(digest(&bytes)).map_err(|_| "delegation_digest")?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    id[6] = (id[6] & 15) | 128;
    id[8] = (id[8] & 63) | 128;
    Ok(Uuid::from_bytes(id))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestProof {
    pub format: String,
    pub owner_id: Uuid,
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub flow_id: String,
    pub key_revision: u64,
    pub executor_epoch: u64,
    pub recovery_generation: u64,
    pub htm: String,
    pub htu: String,
    pub body_sha256: String,
    pub ath: String,
    pub iat: i64,
    pub jti: String,
}
pub fn request_proof(body: &RequestProof, signer: &dyn Signer) -> Result<String> {
    let body = serde_json::to_value(body).map_err(|_| "holder_proof_shape")?;
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(canonical(&body)?),
        sign(PROOF, &body, signer)?
    ))
}
/// Native claim guard; the unbound entry point is deliberately unusable.
pub struct DelegationGuard;
impl DelegationGuard {
    fn check(
        owner: &Owner,
        policy: &Policy,
        op: &Operation,
        call: &Call,
        now: i64,
    ) -> Result<(Registry, String, String, Vec<Uuid>)> {
        let r = Registry::read(owner)?;
        let chain = r.chain(owner, policy.terms.policy_id, now, false)?;
        let node = r
            .proposals
            .get(&policy.terms.policy_id)
            .ok_or("delegation_child_missing")?;
        let t = Registry::body(node)?;
        need(
            op.request == t.task.reservation_request,
            "delegation_task_binding",
        )?;
        let http = call.http.as_ref().ok_or("holder_http_required")?;
        let encoded = http.proof.as_deref().ok_or("holder_proof_required")?;
        need(encoded.len() <= 8192, "holder_proof_limit")?;
        let (payload, sig) = encoded.split_once('.').ok_or("holder_proof_shape")?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| "holder_proof_shape")?;
        need(
            URL_SAFE_NO_PAD.encode(&bytes) == payload,
            "holder_proof_shape",
        )?;
        let value = nanda_action_gate::parse(&bytes)?;
        need(canonical(&value)? == bytes, "holder_proof_shape")?;
        let proof: RequestProof =
            serde_json::from_value(value.clone()).map_err(|_| "holder_proof_shape")?;
        need(
            serde_json::to_value(&proof).map_err(|_| "holder_proof_shape")? == value,
            "holder_proof_shape",
        )?;
        need(
            proof.format == PROOF
                && proof.owner_id == owner.owner_id
                && proof.tenant_id == owner.tenant_id
                && proof.agent_id == call.agent
                && proof.agent_id == t.child_agent_id
                && proof.policy_id == policy.terms.policy_id
                && proof.flow_id == policy.terms.flow_id
                && proof.key_revision == t.child_key_revision
                && proof.executor_epoch == policy.terms.executor_epoch
                && proof.recovery_generation == owner.recovery_generation
                && proof.htm == http.method
                && proof.htu == http.path
                && http.method == "POST"
                && http.path == "/api/mcp"
                && proof.body_sha256 == http.body_digest
                && proof.ath == http.token_digest
                && proof.iat >= 0
                && proof.iat.abs_diff(now) <= 60
                && token(&proof.jti),
            "holder_proof_binding",
        )?;
        verify_signature(
            PROOF,
            &value,
            sig,
            &r.pin(call.agent, proof.key_revision, now)?.public_key,
        )?;
        let digest = digest(encoded.as_bytes());
        if let Some(used) = r.proofs.get(&proof.jti) {
            need(
                used.operation_id == op.id && used.digest == digest,
                "holder_proof_replay",
            )?;
        }
        Ok((r, proof.jti, digest, chain))
    }
}
impl Guard for DelegationGuard {
    fn name(&self) -> &'static str {
        "delegation"
    }
    fn claim(&self, _: &mut Owner, _: &Policy, _: &Operation, _: &Value, _: i64) -> Result<()> {
        Err("holder_http_required")
    }
    fn claim_bound(
        &self,
        owner: &mut Owner,
        policy: &Policy,
        op: &Operation,
        _: &Value,
        call: &Call,
        now: i64,
    ) -> Result<()> {
        let (mut registry, jti, digest, chain) = Self::check(owner, policy, op, call, now)?;
        need(
            !registry.proofs.contains_key(&jti) && registry.proofs.len() < 4096,
            "holder_proof_replay",
        )?;
        for id in chain.iter().skip(1) {
            let p = owner.policies.get(id).ok_or("delegation_parent_missing")?;
            need(p.spent < p.terms.max_actions, "delegation_ancestor_budget")?;
        }
        for id in chain.iter().skip(1) {
            owner
                .policies
                .get_mut(id)
                .ok_or("delegation_parent_missing")?
                .spent += 1;
        }
        let node = registry
            .proposals
            .get(&policy.terms.policy_id)
            .ok_or("delegation_child_missing")?;
        owner.operations.get_mut(&op.id).ok_or("operation_missing")?.constraints.insert("delegation_evidence".into(),json!({"format":PROFILE,"delegation_digest":node.digest,"policy_chain":chain,"holder_proof_digest":digest}));
        registry.proofs.insert(
            jti,
            UsedProof {
                operation_id: op.id,
                digest,
            },
        );
        registry.save(owner)
    }
    fn replay(
        &self,
        owner: &Owner,
        policy: &Policy,
        op: &Operation,
        _: &Value,
        call: &Call,
        now: i64,
    ) -> Result<()> {
        Self::check(owner, policy, op, call, now).map(|_| ())
    }
}
