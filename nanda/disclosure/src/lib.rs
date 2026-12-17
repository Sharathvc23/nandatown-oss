//! Same-control-plane redacted disclosure. Embedded history is never current
//! authority. Native adapters must atomically commit import, nonce and KV CAS.
#![forbid(unsafe_code)]
use chrono::{DateTime, Utc};
use nanda_action_gate::{Result, canonical, digest, need, state::Owner};
use nanda_delegation::{Registry as Holders, Signed, sign, verify_signature};
use nanda_task_evidence::document::{self, Input, Output};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, verifier_for_key};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const PROFILE: &str = "nanda.disclosure/1";
pub const MANIFEST: &str = "nanda.disclosure-manifest/1";
pub const APPROVAL: &str = "nanda.disclosure-approval/1";
pub const WITHDRAWAL: &str = "nanda.disclosure-withdrawal/1";
pub const ASSESSMENT: &str = "nanda.document-assessment/1";
pub const ACCEPTANCE: &str = "nanda.disclosure-acceptance/1";
fn hash(v: &Value) -> Result<String> {
    Ok(digest(&canonical(v)?))
}
fn signed(purpose: &str, body: Value, signer: &dyn Signer) -> Result<Signed> {
    Ok(Signed {
        signature: sign(purpose, &body, signer)?,
        body,
    })
}
fn typed<T: serde::de::DeserializeOwned + Serialize>(body: &Value) -> Result<T> {
    let t: T = serde_json::from_value(body.clone()).map_err(|_| "disclosure_shape")?;
    need(
        serde_json::to_value(&t).map_err(|_| "disclosure_shape")? == *body,
        "disclosure_shape",
    )?;
    Ok(t)
}
fn key(v: &str) -> Result<()> {
    need(v.len() == 64, "disclosure_key")?;
    let b = hex::decode(v).map_err(|_| "disclosure_key")?;
    need(hex::encode(&b) == v, "disclosure_key")?;
    verifier_for_key(SigAlg::Ed25519, &b).map_err(|_| "disclosure_key")?;
    Ok(())
}
fn lease(issued: i64, expires: i64, now: i64) -> Result<()> {
    need(
        issued >= 0 && issued <= now && now < expires && expires - issued <= 300,
        "disclosure_expiry",
    )
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub public_key: String,
    pub revision: u64,
    pub expires_at: i64,
    pub revoked: bool,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferPolicy {
    pub revision: u64,
    pub authorities: BTreeMap<String, String>,
    pub policy: Value,
    pub signature: Value,
    pub expires_at: i64,
    pub revoked: bool,
}
impl TransferPolicy {
    fn validate(&self, now: i64) -> Result<nanda_locp::Policy> {
        need(
            self.revision > 0
                && self.authorities.len() <= 32
                && !self.revoked
                && now < self.expires_at,
            "disclosure_policy_inactive",
        )?;
        for v in self.authorities.values() {
            key(v)?;
        }
        let day = DateTime::<Utc>::from_timestamp(now, 0)
            .ok_or("disclosure_time")?
            .date_naive();
        let policy =
            nanda_locp::verify_policy(&self.policy, &self.signature, &self.authorities, day)?;
        for (field, value) in [
            ("transfer.redacted", json!(true)),
            ("transfer.quantity", json!(1)),
        ] {
            need(
                policy.conditions.iter().any(|c| {
                    c.field == field
                        && c.operator == "=="
                        && c.value == value
                        && c.required
                        && !c.discretionary
                }),
                "disclosure_policy_scope",
            )?;
        }
        Ok(policy)
    }
    fn check(&self, m: &Manifest, now: i64) -> Result<Value> {
        let p = self.validate(now)?;
        let facts = BTreeMap::from([
            ("transfer.redacted".into(), json!(true)),
            ("transfer.quantity".into(), json!(1)),
            ("transfer.artifact".into(), json!(m.artifact_digest)),
            ("transfer.source".into(), json!(m.source_agent_id)),
            ("transfer.destination".into(), json!(m.destination_agent_id)),
            ("transfer.subject".into(), json!(m.subject_id)),
        ]);
        let (outcome, trace) = nanda_locp::replay(&p, &facts)?;
        need(outcome == "COMPLIANT", "disclosure_policy_refused")?;
        Ok(
            json!({"format":"nanda.locp-transfer-check/1","policy_hash":nanda_locp::sha(&self.policy)?,"revision":self.revision,"outcome":outcome,"facts":facts,"trace":trace}),
        )
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preparation {
    pub task_id: Uuid,
    pub source_agent_id: Uuid,
    pub input: Input,
    pub output: Output,
    pub assessment: Signed,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub format: String,
    pub text: String,
}
impl Artifact {
    pub fn from_output(v: &Output) -> Self {
        Self {
            format: document::PROFILE.into(),
            text: v.text.clone(),
        }
    }
    pub fn digest(&self) -> Result<String> {
        hash(&serde_json::to_value(self).map_err(|_| "disclosure_artifact")?)
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub control_plane_id: Uuid,
    pub owner_id: Uuid,
    pub tenant_id: Uuid,
    pub subject_id: Uuid,
    pub source_agent_id: Uuid,
    pub destination_agent_id: Uuid,
    pub source_key_revision: u64,
    pub subject_key_revision: u64,
    pub disclosure_task_id: Uuid,
    pub artifact_digest: String,
    pub source_policy_revision: u64,
    pub destination_policy_revision: u64,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub format: String,
    pub owner_id: Uuid,
    pub subject_key_revision: u64,
    pub manifest_digest: String,
    pub artifact_digest: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub format: String,
    pub manifest: Signed,
    pub approval: Signed,
    pub acceptance: Signed,
    pub artifact: Artifact,
}
/// Independently held offline pins; never taken from the offered package.
pub struct Pins {
    pub control_plane_id: Uuid,
    pub owner_id: Uuid,
    pub tenant_id: Uuid,
    pub subject_id: Uuid,
    pub source_agent_id: Uuid,
    pub destination_agent_id: Uuid,
    pub source_key_revision: u64,
    pub subject_key_revision: u64,
    pub source_public_key: String,
    pub subject_public_key: String,
    pub server_public_key: String,
}
fn manifest(p: &Signed, pins: &Pins, now: i64) -> Result<Manifest> {
    let m: Manifest = typed(&p.body)?;
    need(
        m.format == MANIFEST
            && m.control_plane_id == pins.control_plane_id
            && m.owner_id == pins.owner_id
            && m.tenant_id == pins.tenant_id
            && m.subject_id == pins.subject_id
            && m.source_agent_id == pins.source_agent_id
            && m.destination_agent_id == pins.destination_agent_id
            && m.source_key_revision == pins.source_key_revision
            && m.subject_key_revision == pins.subject_key_revision,
        "disclosure_binding",
    )?;
    need(
        m.source_agent_id != m.destination_agent_id
            && ![
                m.control_plane_id,
                m.owner_id,
                m.tenant_id,
                m.subject_id,
                m.source_agent_id,
                m.destination_agent_id,
                m.disclosure_task_id,
            ]
            .iter()
            .any(Uuid::is_nil)
            && m.nonce.len() == 64
            && m.nonce
                .bytes()
                .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase()),
        "disclosure_fields",
    )?;
    lease(m.issued_at, m.expires_at, now)?;
    verify_signature(MANIFEST, &p.body, &p.signature, &pins.source_public_key)?;
    Ok(m)
}
fn approval(p: &Signed, m: &Manifest, link: &str, pins: &Pins, now: i64) -> Result<Approval> {
    let a: Approval = typed(&p.body)?;
    need(
        a.format == APPROVAL
            && a.owner_id == m.owner_id
            && a.subject_key_revision == m.subject_key_revision
            && a.manifest_digest == link
            && a.artifact_digest == m.artifact_digest
            && a.nonce == m.nonce
            && a.issued_at >= m.issued_at
            && a.expires_at <= m.expires_at,
        "disclosure_approval_binding",
    )?;
    lease(a.issued_at, a.expires_at, now)?;
    verify_signature(APPROVAL, &p.body, &p.signature, &pins.subject_public_key)?;
    Ok(a)
}
/// Historical verification at an explicit instant; no live authority conversion.
pub fn verify_package(p: &Package, pins: &Pins, at: i64) -> Result<Value> {
    need(
        p.format == PROFILE
            && p.artifact.format == document::PROFILE
            && p.artifact.text.len() <= 17_024,
        "disclosure_package",
    )?;
    let m = manifest(&p.manifest, pins, at)?;
    let link = hash(&p.manifest.body)?;
    approval(&p.approval, &m, &link, pins, at)?;
    need(
        p.artifact.digest()? == m.artifact_digest,
        "disclosure_artifact_binding",
    )?;
    verify_signature(
        ACCEPTANCE,
        &p.acceptance.body,
        &p.acceptance.signature,
        &pins.server_public_key,
    )?;
    let b = &p.acceptance.body;
    need(
        b.as_object().is_some_and(|v| v.len() == 10)
            && b["format"] == ACCEPTANCE
            && b["control_plane_id"] == m.control_plane_id.to_string()
            && b["owner_id"] == m.owner_id.to_string()
            && b["task_id"] == m.disclosure_task_id.to_string()
            && b["manifest_digest"] == link
            && b["artifact_digest"] == m.artifact_digest
            && b["criterion"] == document::criteria()
            && b["accepted"] == true
            && b["accepted_at"]
                .as_i64()
                .is_some_and(|t| t >= m.issued_at && t <= at)
            && b["policy_checks"]
                .as_array()
                .is_some_and(|v| v.len() == 2 && v.iter().all(|v| v["outcome"] == "COMPLIANT")),
        "disclosure_acceptance",
    )?;
    Ok(
        json!({"format":"nanda.disclosure-assessment/1","historical_verified":true,"current_authority":"unavailable-offline","live_consent_checked":false,"execution_authorized":false,"artifact_digest":m.artifact_digest}),
    )
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Disclosure {
    pub manifest: Signed,
    pub artifact: Artifact,
    pub acceptance: Signed,
    pub state: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    pub approval: Signed,
    pub revoked: bool,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Imported {
    pub manifest_digest: String,
    pub package_digest: String,
    pub destination_agent_id: Uuid,
    pub key: String,
    pub version: i64,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub control_plane_id: Option<Uuid>,
    pub subject: Option<Subject>,
    pub policies: BTreeMap<Uuid, TransferPolicy>,
    pub preparations: BTreeMap<Uuid, Preparation>,
    pub disclosures: BTreeMap<Uuid, Disclosure>,
    pub consents: BTreeMap<String, Consent>,
    pub withdrawals: BTreeSet<String>,
    pub used_nonces: BTreeMap<String, String>,
    pub imports: BTreeMap<String, Imported>,
}
impl Registry {
    pub fn read(owner: &Owner) -> Result<Self> {
        owner
            .extensions
            .get(PROFILE)
            .map(|v| serde_json::from_value(v.clone()).map_err(|_| "disclosure_journal"))
            .unwrap_or(Ok(Self::default()))
    }
    fn save(self, owner: &mut Owner) -> Result<()> {
        let v = serde_json::to_value(self).map_err(|_| "disclosure_journal")?;
        need(
            canonical(&v)?.len() <= 2 * 1024 * 1024,
            "disclosure_journal_limit",
        )?;
        owner.extensions.insert(PROFILE.into(), v);
        owner.bump()
    }
    pub fn configure(owner: &mut Owner, control: Uuid, subject: Subject, now: i64) -> Result<()> {
        let mut r = Self::read(owner)?;
        need(
            !control.is_nil()
                && r.control_plane_id.is_none_or(|v| v == control)
                && subject.expires_at > now
                && subject.expires_at <= owner.expires_at,
            "disclosure_configuration",
        )?;
        key(&subject.public_key)?;
        let revision = r.subject.as_ref().map(|s| s.revision + 1).unwrap_or(1);
        need(
            revision <= nanda_action_gate::MAX_INTEGER && subject.revision == revision,
            "disclosure_subject_revision",
        )?;
        r.control_plane_id = Some(control);
        r.subject = Some(subject);
        r.save(owner)
    }
    pub fn policy(owner: &mut Owner, agent: Uuid, policy: TransferPolicy, now: i64) -> Result<()> {
        let mut r = Self::read(owner)?;
        need(
            !agent.is_nil()
                && (r.policies.contains_key(&agent) || r.policies.len() < 64)
                && policy.expires_at <= owner.expires_at,
            "disclosure_policy_limit",
        )?;
        need(
            policy.revision == r.policies.get(&agent).map(|p| p.revision + 1).unwrap_or(1)
                && policy.revision <= nanda_action_gate::MAX_INTEGER,
            "disclosure_policy_revision",
        )?;
        if !policy.revoked {
            policy.validate(now)?;
        }
        r.policies.insert(agent, policy);
        r.save(owner)
    }
    pub fn prepare(
        owner: &mut Owner,
        agent: Uuid,
        id: Uuid,
        input: Input,
        output: Output,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<Preparation> {
        need(
            !id.is_nil() && !agent.is_nil() && now < owner.expires_at,
            "document_task",
        )?;
        document::assess(&input, &output)?;
        let mut r = Self::read(owner)?;
        if let Some(old) = r.preparations.get(&id) {
            need(
                old.source_agent_id == agent && old.input == input && old.output == output,
                "document_task_conflict",
            )?;
            return Ok(old.clone());
        }
        need(r.preparations.len() < 32, "document_task_limit")?;
        let artifact = Artifact::from_output(&output);
        let assessment = signed(
            ASSESSMENT,
            json!({"format":ASSESSMENT,"task_id":id,"source_agent_id":agent,"input_digest":hash(&serde_json::to_value(&input).map_err(|_|"document_input")?)?,"artifact_digest":artifact.digest()?,"criterion":document::criteria(),"correct":true,"accepted_at":now,"execution_authorized":false}),
            signer,
        )?;
        let p = Preparation {
            task_id: id,
            source_agent_id: agent,
            input,
            output,
            assessment,
        };
        r.preparations.insert(id, p.clone());
        r.save(owner)?;
        Ok(p)
    }
    fn pins(&self, owner: &Owner, m: &Manifest, signer: &dyn Signer, now: i64) -> Result<Pins> {
        need(
            now < owner.expires_at && !owner.recovery_hold,
            "disclosure_owner_inactive",
        )?;
        let subject = self.subject.as_ref().ok_or("disclosure_subject_missing")?;
        need(
            !subject.revoked
                && subject.expires_at > now
                && subject.revision == m.subject_key_revision,
            "disclosure_subject_revoked",
        )?;
        let holders = Holders::read(owner)?;
        let source = holders
            .holders
            .get(&m.source_agent_id)
            .ok_or("disclosure_source_missing")?;
        need(
            !source.revoked && source.expires_at > now && source.revision == m.source_key_revision,
            "disclosure_source_revoked",
        )?;
        need(
            m.expires_at <= source.expires_at
                && m.expires_at <= subject.expires_at
                && m.expires_at <= owner.expires_at,
            "disclosure_expiry",
        )?;
        Ok(Pins {
            control_plane_id: self.control_plane_id.ok_or("disclosure_configuration")?,
            owner_id: owner.owner_id,
            tenant_id: owner.tenant_id,
            subject_id: owner.owner_id,
            source_agent_id: m.source_agent_id,
            destination_agent_id: m.destination_agent_id,
            source_key_revision: source.revision,
            subject_key_revision: subject.revision,
            source_public_key: source.public_key.clone(),
            subject_public_key: subject.public_key.clone(),
            server_public_key: hex::encode(signer.public_key_bytes()),
        })
    }
    fn policies(&self, m: &Manifest, now: i64) -> Result<Vec<Value>> {
        let mut checks = Vec::new();
        for (agent, revision) in [
            (m.source_agent_id, m.source_policy_revision),
            (m.destination_agent_id, m.destination_policy_revision),
        ] {
            let p = self
                .policies
                .get(&agent)
                .ok_or("disclosure_policy_missing")?;
            need(
                p.revision == revision && m.expires_at <= p.expires_at,
                "disclosure_policy_changed",
            )?;
            checks.push(p.check(m, now)?);
        }
        Ok(checks)
    }
    pub fn offer(
        owner: &mut Owner,
        agent: Uuid,
        preparation: Uuid,
        proposed: Signed,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<Disclosure> {
        let mut r = Self::read(owner)?;
        let m: Manifest = typed(&proposed.body)?;
        need(
            agent == m.source_agent_id && m.disclosure_task_id != preparation,
            "disclosure_separate_task",
        )?;
        let pins = r.pins(owner, &m, signer, now)?;
        manifest(&proposed, &pins, now)?;
        let checks = r.policies(&m, now)?;
        let prep = r
            .preparations
            .get(&preparation)
            .ok_or("document_task_missing")?;
        need(prep.source_agent_id == agent, "document_task_owner")?;
        document::assess(&prep.input, &prep.output)?;
        let artifact = Artifact::from_output(&prep.output);
        need(
            artifact.digest()? == m.artifact_digest,
            "disclosure_artifact_binding",
        )?;
        if let Some(old) = r.disclosures.get(&m.disclosure_task_id) {
            need(
                hash(&old.manifest.body)? == hash(&proposed.body)? && old.state == "accepted",
                "disclosure_task_conflict",
            )?;
            return Ok(old.clone());
        }
        need(r.disclosures.len() < 64, "disclosure_task_limit")?;
        let acceptance = signed(
            ACCEPTANCE,
            json!({"format":ACCEPTANCE,"control_plane_id":m.control_plane_id,"owner_id":owner.owner_id,"task_id":m.disclosure_task_id,"manifest_digest":hash(&proposed.body)?,"artifact_digest":m.artifact_digest,"criterion":document::criteria(),"accepted":true,"accepted_at":now,"policy_checks":checks}),
            signer,
        )?;
        let d = Disclosure {
            manifest: proposed,
            artifact,
            acceptance,
            state: "accepted".into(),
        };
        r.disclosures.insert(m.disclosure_task_id, d.clone());
        r.save(owner)?;
        Ok(d)
    }
    pub fn status(owner: &mut Owner, id: Uuid, state: &str) -> Result<()> {
        need(
            state == "disputed" || state == "withdrawn",
            "disclosure_status",
        )?;
        let mut r = Self::read(owner)?;
        let d = r
            .disclosures
            .get_mut(&id)
            .ok_or("disclosure_task_missing")?;
        if d.state == state {
            return Ok(());
        }
        need(d.state == "accepted", "disclosure_terminal_status")?;
        d.state = state.into();
        r.save(owner)
    }
    pub fn register(
        owner: &mut Owner,
        id: Uuid,
        approved: Signed,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<String> {
        let mut r = Self::read(owner)?;
        let d = r.disclosures.get(&id).ok_or("disclosure_task_missing")?;
        let m: Manifest = typed(&d.manifest.body)?;
        let pins = r.pins(owner, &m, signer, now)?;
        manifest(&d.manifest, &pins, now)?;
        approval(&approved, &m, &hash(&d.manifest.body)?, &pins, now)?;
        r.policies(&m, now)?;
        need(d.state == "accepted", "disclosure_task_inactive")?;
        let link = hash(&serde_json::to_value(&approved).map_err(|_| "disclosure_approval")?)?;
        need(
            !r.withdrawals.contains(&link),
            "disclosure_consent_withdrawn",
        )?;
        if let Some(old) = r.consents.get(&link) {
            need(!old.revoked, "disclosure_consent_withdrawn")?;
            return Ok(link);
        }
        need(r.consents.len() < 128, "disclosure_consent_limit")?;
        r.consents.insert(
            link.clone(),
            Consent {
                approval: approved,
                revoked: false,
            },
        );
        r.save(owner)?;
        Ok(link)
    }
    pub fn withdraw(
        owner: &mut Owner,
        approved: Signed,
        withdrawal: Signed,
        now: i64,
    ) -> Result<()> {
        let mut r = Self::read(owner)?;
        let a: Approval = typed(&approved.body)?;
        let subject = r.subject.as_ref().ok_or("disclosure_subject_missing")?;
        need(
            a.format == APPROVAL
                && a.owner_id == owner.owner_id
                && a.subject_key_revision == subject.revision
                && a.issued_at <= now,
            "disclosure_withdrawal",
        )?;
        verify_signature(
            APPROVAL,
            &approved.body,
            &approved.signature,
            &subject.public_key,
        )?;
        let link = hash(&serde_json::to_value(&approved).map_err(|_| "disclosure_approval")?)?;
        need(
            withdrawal.body.as_object().is_some_and(|v| v.len() == 5)
                && withdrawal.body["format"] == WITHDRAWAL
                && withdrawal.body["owner_id"] == owner.owner_id.to_string()
                && withdrawal.body["approval_digest"] == link
                && withdrawal.body["subject_key_revision"] == a.subject_key_revision
                && withdrawal.body["issued_at"]
                    .as_i64()
                    .is_some_and(|t| t >= a.issued_at && t <= now),
            "disclosure_withdrawal",
        )?;
        verify_signature(
            WITHDRAWAL,
            &withdrawal.body,
            &withdrawal.signature,
            &subject.public_key,
        )?;
        need(
            r.withdrawals.contains(&link) || r.withdrawals.len() < 128,
            "disclosure_consent_limit",
        )?;
        r.withdrawals.insert(link.clone());
        if let Some(c) = r.consents.get_mut(&link) {
            c.revoked = true;
        }
        r.save(owner)
    }
    pub fn export(
        owner: &Owner,
        agent: Uuid,
        id: Uuid,
        consent: &str,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<Package> {
        let r = Self::read(owner)?;
        let d = r.disclosures.get(&id).ok_or("disclosure_task_missing")?;
        let m: Manifest = typed(&d.manifest.body)?;
        need(m.source_agent_id == agent, "disclosure_source_binding")?;
        let c = r
            .consents
            .get(consent)
            .ok_or("disclosure_consent_missing")?;
        need(
            !c.revoked && !r.withdrawals.contains(consent) && d.state == "accepted",
            "disclosure_consent_withdrawn",
        )?;
        let p = Package {
            format: PROFILE.into(),
            manifest: d.manifest.clone(),
            approval: c.approval.clone(),
            acceptance: d.acceptance.clone(),
            artifact: d.artifact.clone(),
        };
        let pins = r.pins(owner, &m, signer, now)?;
        verify_package(&p, &pins, now)?;
        r.policies(&m, now)?;
        Ok(p)
    }
    /// Return an import plan. Native code must also lock current peer ownership,
    /// perform native KV CAS and call record_import in the SAME SQL transaction.
    pub fn import_plan(
        owner: &Owner,
        agent: Uuid,
        p: &Package,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<ImportPlan> {
        let m: Manifest = typed(&p.manifest.body)?;
        need(
            m.destination_agent_id == agent,
            "disclosure_destination_binding",
        )?;
        let r = Self::read(owner)?;
        let consent = hash(&serde_json::to_value(&p.approval).map_err(|_| "disclosure_approval")?)?;
        let current = Self::export(
            owner,
            m.source_agent_id,
            m.disclosure_task_id,
            &consent,
            signer,
            now,
        )?;
        let offered = hash(&serde_json::to_value(p).map_err(|_| "disclosure_package")?)?;
        need(
            offered == hash(&serde_json::to_value(current).map_err(|_| "disclosure_package")?)?,
            "disclosure_package_binding",
        )?;
        let link = hash(&p.manifest.body)?;
        if let Some(old) = r.used_nonces.get(&m.nonce) {
            need(old == &link, "disclosure_nonce_conflict")?;
        }
        let key = format!("nanda.disclosure.{}", m.disclosure_task_id);
        let replay = r.imports.get(&link).cloned();
        need(
            replay.is_some() || !r.used_nonces.contains_key(&m.nonce),
            "disclosure_import_missing",
        )?;
        if let Some(old) = &replay {
            need(
                old.package_digest == offered
                    && old.destination_agent_id == agent
                    && old.key == key,
                "disclosure_import_binding",
            )?;
        }
        Ok(ImportPlan {
            manifest: m,
            manifest_digest: link,
            package_digest: offered,
            key,
            value: json!({"format":"nanda.imported-disclosure/1","manifest_digest":hash(&p.manifest.body)?,"artifact":p.artifact}),
            replay,
        })
    }
    pub fn record_import(owner: &mut Owner, plan: &ImportPlan, version: i64) -> Result<()> {
        if let Some(old) = &plan.replay {
            return need(old.version == version, "disclosure_import_cas");
        }
        need(version > 0, "disclosure_import_cas")?;
        let mut r = Self::read(owner)?;
        need(
            r.imports.len() < 128
                && r.used_nonces.len() < 128
                && !r.used_nonces.contains_key(&plan.manifest.nonce),
            "disclosure_nonce_conflict",
        )?;
        r.used_nonces
            .insert(plan.manifest.nonce.clone(), plan.manifest_digest.clone());
        r.imports.insert(
            plan.manifest_digest.clone(),
            Imported {
                manifest_digest: plan.manifest_digest.clone(),
                package_digest: plan.package_digest.clone(),
                destination_agent_id: plan.manifest.destination_agent_id,
                key: plan.key.clone(),
                version,
            },
        );
        r.save(owner)
    }
}
pub struct ImportPlan {
    pub manifest: Manifest,
    pub manifest_digest: String,
    pub package_digest: String,
    pub key: String,
    pub value: Value,
    pub replay: Option<Imported>,
}
/// Explicit COSE wrapper; original task-evidence content type remains strict.
pub fn export_cose(p: &Package, control: Uuid, signer: &dyn Signer) -> Result<Vec<u8>> {
    let did = sm_signing::did_key(SigAlg::Ed25519, &signer.public_key_bytes());
    let fragment = did.trim_start_matches("did:key:");
    let pin = nanda_evidence_signing::PinnedKey::new(
        control.to_string(),
        format!("{did}#{fragment}"),
        did,
        signer.public_key_bytes(),
    )
    .map_err(|_| "disclosure_cose_pin")?;
    pin.export_disclosure_cose(
        &control.to_string(),
        &canonical(&serde_json::to_value(p).map_err(|_| "disclosure_package")?)?,
        signer,
    )
    .map_err(|_| "disclosure_cose")
}
