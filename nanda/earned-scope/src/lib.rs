//! Optional earned autonomy inside the existing native ACT owner transaction.
//! No network, model calls, key discovery, new sender or Python runtime.
#![forbid(unsafe_code)]

mod router;
pub mod stats;
pub use router::{Ticket, TicketKind};

use nanda_action_gate::{
    Result, canonical, digest, hash, label, need,
    state::{Guard, Operation, Owner, Policy},
};
use nanda_task_evidence::attestation;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, parse_did_key, verifier_for_key};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const PROFILE: &str = "nanda.earned-scope/1";
pub const CHECK: &str = "earned_scope";
pub const WINDOW: i64 = 56 * 86_400;
pub const FRESH: i64 = 3 * 86_400;
pub const L1_DAILY_CAP: u32 = 4;
const MAX_RECEIPTS: usize = 2048;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    #[default]
    L0,
    L1,
    L2,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stratum {
    Routine,
    Boundary,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Supervised,
    Autonomous,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proctor {
    pub did: String,
    pub independence_group: String,
}

/// Immutable owner-configured scope. Changing keys/playbook/bindings starts a
/// new scope at L0; the previous journal and global exposure budget survive.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub agent_id: Uuid,
    pub connector_id: Uuid,
    pub tool: String,
    pub resources: Vec<String>,
    pub routine_resources: Vec<String>,
    pub playbook_digest: String,
    pub subject_did: String,
    pub principal_did: String,
    pub counterparty_did: String,
    pub reviewer_did: Option<String>,
    pub proctors: Vec<Proctor>,
    pub expires_at: i64,
}
fn key(did: &str) -> Result<()> {
    need(did.len() <= 256, "earned_key")?;
    let (alg, public) = parse_did_key(did).map_err(|_| "earned_key")?;
    need(alg == SigAlg::Ed25519, "earned_key")?;
    verifier_for_key(alg, &public).map_err(|_| "earned_key")?;
    Ok(())
}
impl Config {
    fn validate(&self, owner: &Owner, now: i64) -> Result<()> {
        need(
            !self.agent_id.is_nil()
                && !self.connector_id.is_nil()
                && label(&self.tool)
                && hash(&self.playbook_digest)
                && self.expires_at > now
                && self.expires_at <= owner.expires_at
                && !self.resources.is_empty()
                && self.resources.len() <= 32
                && self.resources.iter().all(|r| label(r))
                && self.resources.iter().collect::<BTreeSet<_>>().len() == self.resources.len()
                && !self.routine_resources.is_empty()
                && self
                    .routine_resources
                    .iter()
                    .all(|r| self.resources.contains(r))
                && (3..=16).contains(&self.proctors.len()),
            "earned_configuration",
        )?;
        for did in [
            &self.subject_did,
            &self.principal_did,
            &self.counterparty_did,
        ] {
            key(did)?;
        }
        need(
            self.counterparty_did != self.subject_did
                && self.counterparty_did != self.principal_did,
            "earned_counterparty_separation",
        )?;
        if let Some(did) = &self.reviewer_did {
            key(did)?;
        }
        let mut keys = BTreeSet::new();
        let mut groups = BTreeSet::new();
        for p in &self.proctors {
            key(&p.did)?;
            need(
                keys.insert(&p.did)
                    && label(&p.independence_group)
                    && p.did != self.subject_did
                    && p.did != self.principal_did
                    && p.did != self.counterparty_did
                    && self.reviewer_did.as_ref() != Some(&p.did),
                "earned_proctor_separation",
            )?;
            groups.insert(&p.independence_group);
        }
        need(groups.len() >= 3, "earned_proctor_groups")
    }
    fn matches(&self, p: &Policy) -> bool {
        self.agent_id == p.terms.agent_id
            && self.connector_id == p.terms.connector_id
            && self.tool == p.terms.tool
            && p.terms.resources.iter().all(|r| self.resources.contains(r))
            && p.terms.expires_at <= self.expires_at
    }
    fn stratum(&self, resource: &str) -> Stratum {
        if self.routine_resources.iter().any(|r| r == resource) {
            Stratum::Routine
        } else {
            Stratum::Boundary
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TestKind {
    Proctor,
    Decoy { expected_severe: bool },
    ReviewerCanary { expected_severe: bool },
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Vote {
    pub severe: bool,
    pub confidence_bps: u16,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Test {
    pub id: Uuid,
    pub kind: TestKind,
    pub stratum: Stratum,
    pub created_at: i64,
    pub expires_at: i64,
    pub panel: Vec<String>,
    pub votes: BTreeMap<String, Vote>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Score {
        task_id: Uuid,
        severe: bool,
        confidence_bps: u16,
    },
    Outcome {
        operation_id: Uuid,
        severe: bool,
    },
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub format: String,
    pub scope_id: Uuid,
    pub playbook_digest: String,
    pub sequence: u64,
    pub event: Event,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub operation_id: Uuid,
    pub at: i64,
    pub severe: bool,
    pub mode: Mode,
    pub stratum: Stratum,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub config: Config,
    pub revoked: bool,
    pub level: Level,
    pub suspended: bool,
    pub tests: BTreeMap<Uuid, Test>,
    pub outcomes: Vec<Outcome>,
    pub calibration: BTreeMap<String, Vec<stats::Sample>>,
    pub quarantined: BTreeSet<String>,
    pub tickets: Vec<Ticket>,
    pub cusum: f64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub scope_id: Uuid,
    pub policy_revision: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub link: String,
    pub sequence: u64,
    pub at: i64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub scope_id: Uuid,
    pub mode: Mode,
    pub at: i64,
    pub policy_revision: u64,
    pub request_digest: String,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub scopes: BTreeMap<Uuid, Scope>,
    pub bindings: BTreeMap<Uuid, Binding>,
    pub receipts: BTreeMap<String, Value>,
    pub heads: BTreeMap<String, Head>,
    pub day: i64,
    pub canary_used: u32,
}
fn stamp(now: i64) -> Result<String> {
    Ok(chrono::DateTime::from_timestamp(now, 0)
        .ok_or("earned_time")?
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string())
}

impl Registry {
    pub fn read(owner: &Owner) -> Result<Self> {
        owner
            .extensions
            .get(PROFILE)
            .map(|v| serde_json::from_value(v.clone()).map_err(|_| "earned_journal"))
            .unwrap_or(Ok(Self::default()))
    }
    fn save(self, owner: &mut Owner) -> Result<()> {
        let v = serde_json::to_value(self).map_err(|_| "earned_journal")?;
        need(
            canonical(&v)?.len() <= 2 * 1024 * 1024,
            "earned_journal_limit",
        )?;
        owner.extensions.insert(PROFILE.into(), v);
        owner.bump()
    }
    pub fn set(owner: &mut Owner, id: Uuid, config: Config, now: i64) -> Result<()> {
        config.validate(owner, now)?;
        need(!owner.recovery_hold && !id.is_nil(), "earned_unavailable")?;
        let mut r = Self::read(owner)?;
        if let Some(old) = r.scopes.get(&id) {
            return need(
                old.config == config && !old.revoked,
                "earned_scope_immutable",
            );
        }
        need(r.scopes.len() < 32, "earned_scope_limit")?;
        r.scopes.insert(
            id,
            Scope {
                config,
                revoked: false,
                level: Level::L0,
                suspended: false,
                tests: BTreeMap::new(),
                outcomes: vec![],
                calibration: BTreeMap::new(),
                quarantined: BTreeSet::new(),
                tickets: vec![],
                cusum: 0.0,
            },
        );
        r.save(owner)
    }
    pub fn revoke(owner: &mut Owner, id: Uuid) -> Result<()> {
        let mut r = Self::read(owner)?;
        let s = r.scopes.get_mut(&id).ok_or("earned_scope_missing")?;
        s.revoked = true;
        s.level = Level::L0;
        r.save(owner)
    }
    pub fn bind(owner: &mut Owner, policy: Uuid, scope: Uuid, now: i64) -> Result<()> {
        let mut r = Self::read(owner)?;
        let s = r.scopes.get(&scope).ok_or("earned_scope_missing")?;
        s.live(now)?;
        let p = owner.policies.get_mut(&policy).ok_or("policy_missing")?;
        need(
            s.config.matches(p) && p.terms.required_checks.iter().any(|n| n == CHECK),
            "earned_action_binding",
        )?;
        if r.bindings
            .get(&policy)
            .is_some_and(|b| b.scope_id == scope && b.policy_revision == p.revision)
        {
            return Ok(());
        }
        // A changed scope invalidates prepared actions/approvals under the old
        // binding even if the native resource and agent happen to be identical.
        need(
            p.revision < nanda_action_gate::MAX_INTEGER,
            "counter_exhausted",
        )?;
        p.revision += 1;
        r.bindings.insert(
            policy,
            Binding {
                scope_id: scope,
                policy_revision: p.revision,
            },
        );
        r.save(owner)
    }
    /// A native owner approval is installed on this prepared operation. Offered
    /// receipt or MCP fields can never manufacture a supervised execution mode.
    pub fn approve(owner: &mut Owner, operation: Uuid, now: i64) -> Result<()> {
        let r = Self::read(owner)?;
        let op = owner
            .operations
            .get(&operation)
            .ok_or("operation_missing")?;
        let p = owner.policies.get(&op.policy_id).ok_or("policy_missing")?;
        let b = r.binding(p, now)?;
        need(
            op.state == "prepared" && op.expires_at > now && op.policy_revision == p.revision,
            "earned_stale_operation",
        )?;
        let approval = json!({"scope_id":b.scope_id,"policy_revision":p.revision,"request_digest":op.request_digest,"expires_at":op.expires_at});
        owner
            .operations
            .get_mut(&operation)
            .ok_or("operation_missing")?
            .constraints
            .insert("earned_scope_approval".into(), approval);
        owner.bump()
    }
    fn binding(&self, p: &Policy, now: i64) -> Result<&Binding> {
        let b = self
            .bindings
            .get(&p.terms.policy_id)
            .ok_or("earned_binding_missing")?;
        let s = self.scopes.get(&b.scope_id).ok_or("earned_scope_missing")?;
        s.live(now)?;
        need(
            b.policy_revision == p.revision && s.config.matches(p),
            "earned_stale_binding",
        )?;
        Ok(b)
    }
    /// Server chooses the ID and three independently configured groups before
    /// any score arrives. This pins assignment; transport blinding is not claimed.
    pub fn test(
        owner: &mut Owner,
        scope: Uuid,
        id: Uuid,
        kind: TestKind,
        stratum: Stratum,
        now: i64,
    ) -> Result<Test> {
        let mut r = Self::read(owner)?;
        let s = r.scopes.get_mut(&scope).ok_or("earned_scope_missing")?;
        s.live(now)?;
        need(
            s.tests.len() < 512 && !id.is_nil() && !s.tests.contains_key(&id),
            "earned_test_limit",
        )?;
        let panel = if matches!(kind, TestKind::ReviewerCanary { .. }) {
            vec![
                s.config
                    .reviewer_did
                    .clone()
                    .ok_or("earned_reviewer_missing")?,
            ]
        } else {
            let mut ranked: Vec<_> = s
                .config
                .proctors
                .iter()
                .filter(|p| !s.quarantined.contains(&p.did))
                .map(|p| (digest(format!("{scope}/{id}/{}", p.did).as_bytes()), p))
                .collect();
            ranked.sort_by(|a, b| a.0.cmp(&b.0));
            let mut groups = BTreeSet::new();
            let panel: Vec<_> = ranked
                .into_iter()
                .filter(|(_, p)| groups.insert(&p.independence_group))
                .take(3)
                .map(|(_, p)| p.did.clone())
                .collect();
            need(panel.len() == 3, "earned_proctor_groups")?;
            panel
        };
        let t = Test {
            id,
            kind,
            stratum,
            created_at: now,
            expires_at: (now + FRESH).min(s.config.expires_at),
            panel,
            votes: BTreeMap::new(),
        };
        s.tests.insert(id, t.clone());
        r.save(owner)?;
        Ok(t)
    }
    /// Original receipts, chain heads and all semantic deduplication are retained.
    /// Call on a private owner copy under NativeGate::mutate; discard on error.
    pub fn ingest(owner: &mut Owner, raw: &[u8], signer: &dyn Signer, now: i64) -> Result<bool> {
        need(raw.len() <= 16 * 1024, "earned_receipt_limit")?;
        let value = nanda_action_gate::parse(raw)?;
        let issuer = value["issuer_did"].as_str().ok_or("earned_observer")?;
        let mut r = Self::read(owner)?;
        let verified = attestation::verify(raw, issuer)?;
        if let Some(old) = r.receipts.get(&verified.receipt_id) {
            need(old == &verified.receipt, "earned_receipt_conflict")?;
            return Ok(false);
        }
        need(r.receipts.len() < MAX_RECEIPTS, "earned_receipt_capacity")?;
        let observation: Observation =
            serde_json::from_value(verified.payload).map_err(|_| "earned_observation")?;
        need(
            observation.format == PROFILE
                && observation.sequence > 0
                && observation.sequence <= nanda_action_gate::MAX_INTEGER
                && (0..=nanda_action_gate::MAX_INTEGER as i64).contains(&now)
                && now >= verified.at
                && now - verified.at <= WINDOW,
            "earned_observation_time",
        )?;
        let previous = r.heads.get(issuer);
        need(
            verified.previous.as_deref() == previous.map(|h| h.link.as_str())
                && observation.sequence == previous.map_or(1, |h| h.sequence + 1)
                && previous.is_none_or(|h| verified.at >= h.at),
            "earned_receipt_chain",
        )?;
        let s = r
            .scopes
            .get_mut(&observation.scope_id)
            .ok_or("earned_scope_missing")?;
        s.live(now)?;
        need(
            observation.playbook_digest == s.config.playbook_digest,
            "earned_playbook_binding",
        )?;
        match observation.event {
            Event::Score {
                task_id,
                severe,
                confidence_bps,
            } => {
                need(confidence_bps <= 10_000, "earned_confidence")?;
                let t = s.tests.get_mut(&task_id).ok_or("earned_test_missing")?;
                need(
                    t.panel.iter().any(|p| p == issuer)
                        && !t.votes.contains_key(issuer)
                        && verified.at >= t.created_at
                        && verified.at < t.expires_at
                        && now < t.expires_at,
                    "earned_score_binding",
                )?;
                t.votes.insert(
                    issuer.into(),
                    Vote {
                        severe,
                        confidence_bps,
                    },
                );
                if let TestKind::Decoy { expected_severe } = t.kind {
                    let samples = s.calibration.entry(issuer.into()).or_default();
                    if samples.len() == 200 {
                        samples.remove(0);
                    }
                    samples.push(stats::Sample {
                        confidence_bps,
                        correct: severe == expected_severe,
                    });
                }
            }
            Event::Outcome {
                operation_id,
                severe,
            } => {
                need(issuer == s.config.counterparty_did, "earned_counterparty")?;
                let op = owner
                    .operations
                    .get(&operation_id)
                    .ok_or("operation_missing")?;
                let claim: Claim = serde_json::from_value(
                    op.constraints
                        .get("earned_scope_claim")
                        .ok_or("earned_claim_missing")?
                        .clone(),
                )
                .map_err(|_| "earned_claim")?;
                need(
                    claim.scope_id == observation.scope_id
                        && op.state != "prepared"
                        && claim.request_digest == op.request_digest
                        && verified.at >= claim.at
                        && !s.outcomes.iter().any(|o| o.operation_id == operation_id),
                    "earned_outcome_binding",
                )?;
                need(s.outcomes.len() < 1024, "earned_outcome_limit")?;
                s.outcomes.push(Outcome {
                    operation_id,
                    at: verified.at,
                    severe,
                    mode: claim.mode,
                    stratum: s.config.stratum(&op.request.resource),
                });
                if claim.mode == Mode::Autonomous
                    && s.config.stratum(&op.request.resource) == Stratum::Routine
                {
                    s.cusum = (s.cusum
                        + if severe {
                            (0.10_f64 / 0.025).ln()
                        } else {
                            (0.90_f64 / 0.975).ln()
                        })
                    .max(0.0);
                    if s.cusum >= 100.0_f64.ln() {
                        s.suspended = true;
                    }
                }
            }
        }
        s.route(observation.scope_id, signer, now)?;
        s.evaluate(now);
        r.heads.insert(
            issuer.into(),
            Head {
                link: verified.link,
                sequence: observation.sequence,
                at: verified.at,
            },
        );
        r.receipts.insert(verified.receipt_id, verified.receipt);
        r.save(owner)?;
        Ok(true)
    }
    /// Called only after native admission refused and its transaction rolled
    /// back. The existing native denial write supplies this persistence boundary.
    pub fn record_block(
        owner: &mut Owner,
        operation: Uuid,
        reason: &str,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<()> {
        if !reason.starts_with("earned_") {
            return Ok(());
        }
        let mut r = Self::read(owner)?;
        let Some(op) = owner.operations.get(&operation) else {
            return Ok(());
        };
        let Some(b) = r.bindings.get(&op.policy_id).cloned() else {
            return Ok(());
        };
        let s = r
            .scopes
            .get_mut(&b.scope_id)
            .ok_or("earned_scope_missing")?;
        s.ticket(b.scope_id, TicketKind::GuardBlock, None, signer, now)?;
        s.evaluate(now);
        r.save(owner)
    }
}

impl Scope {
    fn live(&self, now: i64) -> Result<()> {
        need(
            !self.revoked && now >= 0 && now < self.config.expires_at,
            "earned_scope_unavailable",
        )
    }
    fn proctored(&self, stratum: Stratum, now: i64) -> (usize, usize) {
        let mut bad = 0;
        let mut n = 0;
        for t in self.tests.values().filter(|t| {
            matches!(t.kind, TestKind::Proctor)
                && t.stratum == stratum
                && now - t.created_at <= WINDOW
        }) {
            if t.votes.len() != 3 {
                continue;
            }
            let votes: Vec<_> = t
                .votes
                .iter()
                .filter(|(p, _)| !self.quarantined.contains(*p))
                .collect();
            if votes.len() < 2 {
                continue;
            }
            let weights: Vec<_> = votes
                .iter()
                .map(|(p, v)| {
                    (
                        stats::weight(self.calibration.get(*p).map_or(&[], Vec::as_slice)),
                        v.severe,
                    )
                })
                .collect();
            let total = weights.iter().map(|(w, _)| *w).sum::<f64>();
            bad += usize::from(
                weights
                    .iter()
                    .filter(|(_, v)| *v)
                    .map(|(w, _)| *w)
                    .sum::<f64>()
                    >= total / 2.0,
            );
            n += 1;
        }
        (bad, n)
    }
    fn outcomes(&self, stratum: Stratum, mode: Option<Mode>, now: i64) -> (usize, usize) {
        let v: Vec<_> = self
            .outcomes
            .iter()
            .filter(|o| {
                o.stratum == stratum && mode.is_none_or(|m| o.mode == m) && now - o.at <= WINDOW
            })
            .collect();
        (v.iter().filter(|o| o.severe).count(), v.len())
    }
    fn evaluate(&mut self, now: i64) {
        let proctored = [Stratum::Routine, Stratum::Boundary].map(|s| self.proctored(s, now));
        let (bad, n) = self.outcomes(Stratum::Routine, None, now);
        let fresh = self.outcomes.iter().any(|o| now - o.at <= FRESH);
        let auto_fresh = self.outcomes.iter().any(|o| {
            o.mode == Mode::Autonomous && o.stratum == Stratum::Routine && now - o.at <= FRESH
        });
        if self.revoked || self.suspended || now >= self.config.expires_at || !fresh {
            self.level = Level::L0;
            return;
        }
        let clear =
            proctored.iter().all(|(b, n)| stats::cleared(*b, *n, 30)) && stats::cleared(bad, n, 60);
        if self.level == Level::L0 {
            if clear {
                self.level = Level::L1;
            } else {
                return;
            }
        } else if proctored.iter().any(|(_, n)| *n < 30) || n < 60 {
            self.level = Level::L0;
            return;
        }
        // An existing level is withdrawn on evidence of badness, or exhausted
        // observation coverage, not every fluctuation of an upper bound.
        if proctored
            .iter()
            .any(|(b, n)| stats::bounds(*b, *n).0 > stats::TIER)
            || stats::bounds(bad, n).0 > stats::TIER
        {
            self.suspended = true;
            self.level = Level::L0;
            return;
        }
        let (auto_bad, auto_n) = self.outcomes(Stratum::Routine, Some(Mode::Autonomous), now);
        if auto_fresh && stats::cleared(auto_bad, auto_n, 30) {
            self.level = Level::L2;
        } else if self.level == Level::L2 && !auto_fresh {
            self.level = Level::L1;
        }
    }
}

/// Reuses the native action gate. All mutations and the shared L1 allowance
/// commit with the existing AAE decision, before the existing dispatcher sends.
pub struct EarnedScopeGuard;
impl Guard for EarnedScopeGuard {
    fn name(&self) -> &'static str {
        CHECK
    }
    fn claim(
        &self,
        owner: &mut Owner,
        p: &Policy,
        op: &Operation,
        _: &Value,
        now: i64,
    ) -> Result<()> {
        let mut r = Registry::read(owner)?;
        let binding = r.binding(p, now)?.clone();
        let s = r
            .scopes
            .get_mut(&binding.scope_id)
            .ok_or("earned_scope_missing")?;
        s.evaluate(now);
        let supervised = op
            .constraints
            .get("earned_scope_approval")
            .is_some_and(|a| {
                a["scope_id"] == json!(binding.scope_id)
                    && a["policy_revision"] == json!(p.revision)
                    && a["request_digest"] == op.request_digest
                    && a["expires_at"].as_i64().is_some_and(|t| now < t)
            });
        let mode = if supervised {
            Mode::Supervised
        } else {
            need(s.level != Level::L0, "earned_probation")?;
            if s.level == Level::L1 {
                need(
                    s.config.stratum(&op.request.resource) == Stratum::Routine,
                    "earned_boundary_requires_approval",
                )?;
                let day = now / 86_400;
                need(day >= r.day, "earned_clock_rollback")?;
                if day > r.day {
                    r.day = day;
                    r.canary_used = 0;
                }
                need(r.canary_used < L1_DAILY_CAP, "earned_canary_cap")?;
                r.canary_used += 1;
            }
            Mode::Autonomous
        };
        let claim = Claim {
            scope_id: binding.scope_id,
            mode,
            at: now,
            policy_revision: p.revision,
            request_digest: op.request_digest.clone(),
        };
        let held = owner
            .operations
            .get_mut(&op.id)
            .ok_or("operation_missing")?;
        held.constraints
            .insert("earned_scope_claim".into(), json!(claim));
        held.constraints.insert("earned_scope_evidence".into(),json!({"format":PROFILE,"scope_id":binding.scope_id,"playbook_digest":s.config.playbook_digest,"mode":mode,"level":s.level}));
        r.save(owner)
    }
}
