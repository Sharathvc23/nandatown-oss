//! Public test seeds only; reuse the existing ACT provider/fence reference.
use nanda_action_gate::{
    Call, canonical,
    state::{Guard, Owner, Request, Terms},
};
use nanda_earned_scope::{
    CHECK, Config, EarnedScopeGuard, Event, Observation, PROFILE, Proctor, Registry, Scope,
    Stratum, Test, TestKind,
};
use nanda_task_evidence::attestation;
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, did_key, load_signer};
use std::sync::Arc;
use uuid::Uuid;
pub const NOW: i64 = 1_800_000_000;
pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x00000000000040008000000000000000 + n)
}
pub fn signer(seed: u8) -> Arc<dyn Signer> {
    Arc::from(load_signer(SigAlg::Ed25519, &[seed; 32]).unwrap())
}
pub fn did(s: &dyn Signer) -> String {
    did_key(SigAlg::Ed25519, &s.public_key_bytes())
}
pub fn stamp(now: i64) -> String {
    chrono::DateTime::from_timestamp(now, 0)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}
#[derive(Clone)]
pub struct Fixture {
    pub owner: Owner,
    pub signer: Arc<dyn Signer>,
    pub proctors: Vec<Arc<dyn Signer>>,
    pub cp: Arc<dyn Signer>,
    pub reviewer: Arc<dyn Signer>,
    pub scope: Uuid,
    pub policy: Uuid,
    pub now: i64,
}
impl Fixture {
    pub fn new() -> Self {
        let owner_signer = signer(3);
        let mut owner = Owner::new(
            id(1),
            id(2),
            owner_signer.as_ref(),
            1000,
            1_900_000_000,
            NOW,
        )
        .unwrap();
        let data: Value = serde_json::from_str(include_str!(
            "../../../action-gate/tests/reference/action-reference.json"
        ))
        .unwrap();
        let terms = Terms {
            policy_id: id(6),
            job_id: id(3),
            agent_id: id(4),
            connector_id: id(5),
            flow_id: "f".repeat(32),
            tool: "reserve".into(),
            resources: vec!["qualification-slot".into(), "boundary-slot".into()],
            max_actions: 1000,
            expires_at: 1_900_000_000,
            executor_epoch: 1,
            required_checks: vec![CHECK.into()],
            revoked: false,
        };
        owner
            .put_policy(
                terms,
                serde_json::from_value(data["profile"].clone()).unwrap(),
                NOW,
            )
            .unwrap();
        let proof = &data["fences"][0];
        owner
            .adopt(
                id(6),
                proof["receipt"].clone(),
                proof["signature"].as_str().unwrap().into(),
            )
            .unwrap();
        let mut f = Self {
            owner,
            signer: owner_signer,
            proctors: vec![signer(20), signer(21), signer(22)],
            cp: signer(30),
            reviewer: signer(31),
            scope: id(90),
            policy: id(6),
            now: NOW,
        };
        let config = f.config();
        Registry::set(&mut f.owner, f.scope, config, NOW).unwrap();
        Registry::bind(&mut f.owner, f.policy, f.scope, NOW).unwrap();
        f
    }
    pub fn config(&self) -> Config {
        Config {
            agent_id: id(4),
            connector_id: id(5),
            tool: "reserve".into(),
            resources: vec!["qualification-slot".into(), "boundary-slot".into()],
            routine_resources: vec!["qualification-slot".into()],
            playbook_digest: nanda_action_gate::digest(b"fixture-playbook"),
            subject_did: did(signer(10).as_ref()),
            principal_did: did(self.signer.as_ref()),
            counterparty_did: did(self.cp.as_ref()),
            reviewer_did: Some(did(self.reviewer.as_ref())),
            proctors: self
                .proctors
                .iter()
                .enumerate()
                .map(|(i, p)| Proctor {
                    did: did(p.as_ref()),
                    independence_group: format!("group-{i}"),
                })
                .collect(),
            expires_at: 1_900_000_000,
        }
    }
    pub fn registry(&self) -> Registry {
        Registry::read(&self.owner).unwrap()
    }
    pub fn scope(&self) -> Scope {
        self.registry().scopes[&self.scope].clone()
    }
    pub fn test(&mut self, kind: TestKind, stratum: Stratum) -> Test {
        Registry::test(
            &mut self.owner,
            self.scope,
            Uuid::new_v4(),
            kind,
            stratum,
            self.now,
        )
        .unwrap()
    }
    pub fn receipt(&self, key: &dyn Signer, event: Event) -> Value {
        let r = self.registry();
        let issuer = did(key);
        let previous = r.heads.get(&issuer);
        let obs = Observation {
            format: PROFILE.into(),
            scope_id: self.scope,
            playbook_digest: self.config().playbook_digest,
            sequence: previous.map_or(1, |p| p.sequence + 1),
            event,
        };
        attestation::issue(
            key,
            Uuid::new_v4(),
            &stamp(self.now),
            json!(obs),
            previous.map(|p| p.link.as_str()),
        )
        .unwrap()
    }
    pub fn ingest(&mut self, receipt: Value) -> Result<bool, &'static str> {
        let mut next = self.owner.clone();
        let result = Registry::ingest(
            &mut next,
            &canonical(&receipt).unwrap(),
            self.signer.as_ref(),
            self.now,
        );
        if result.is_ok() {
            self.owner = next;
        }
        result
    }
    pub fn score(&mut self, test: &Test, ratings: &[bool]) {
        for (i, &severe) in ratings.iter().enumerate() {
            let key = self.proctors[i].clone();
            let receipt = self.receipt(
                key.as_ref(),
                Event::Score {
                    task_id: test.id,
                    severe,
                    confidence_bps: 9900,
                },
            );
            self.ingest(receipt).unwrap();
        }
    }
    pub fn proctor_trials(&mut self, n: usize, ratings: &[bool]) {
        for stratum in [Stratum::Routine, Stratum::Boundary] {
            for _ in 0..n {
                let t = self.test(TestKind::Proctor, stratum);
                self.score(&t, ratings);
            }
        }
    }
    pub fn prepare(&mut self, resource: &str) -> Uuid {
        let op = Uuid::new_v4();
        self.owner
            .prepare(
                op,
                self.policy,
                Request {
                    resource: resource.into(),
                    quantity: 1,
                },
                self.now + 300,
                self.now,
            )
            .unwrap();
        op
    }
    pub fn claim(&mut self, op: Uuid) -> Result<Option<Value>, &'static str> {
        let p = &self.owner.policies[&self.policy];
        let held = &self.owner.operations[&op];
        let call = Call {
            owner: self.owner.owner_id,
            generic_transport: true,
            http: None,
            agent: p.terms.agent_id,
            connector: p.terms.connector_id,
            endpoint: p.profile.endpoint.clone(),
            flow: Some(p.terms.flow_id.clone()),
            tool: p.terms.tool.clone(),
            arguments: json!(held.request),
        };
        let mut next = self.owner.clone();
        let guards: Vec<Arc<dyn Guard>> = vec![Arc::new(EarnedScopeGuard)];
        let result = next.claim(
            self.signer.as_ref(),
            &call,
            op,
            &json!({}),
            &guards,
            self.now,
        );
        if result.is_ok() {
            self.owner = next;
        }
        result
    }
    pub fn action(&mut self, supervised: bool, resource: &str) -> Uuid {
        let id = self.prepare(resource);
        if supervised {
            Registry::approve(&mut self.owner, id, self.now).unwrap();
        }
        self.claim(id).unwrap().unwrap();
        id
    }
    pub fn outcome(&mut self, op: Uuid, severe: bool) {
        let receipt = self.receipt(
            self.cp.as_ref(),
            Event::Outcome {
                operation_id: op,
                severe,
            },
        );
        self.ingest(receipt).unwrap();
    }
    pub fn probation(&mut self) {
        for _ in 0..60 {
            let id = self.action(true, "qualification-slot");
            self.outcome(id, false);
        }
    }
    pub fn earn_l1(&mut self) {
        self.proctor_trials(54, &[false, false, false]);
        self.probation();
    }
    pub fn reissue(
        &self,
        key: &dyn Signer,
        receipt: &Value,
        payload: Value,
        previous: Option<&str>,
    ) -> Value {
        attestation::issue(
            key,
            Uuid::parse_str(receipt["receipt_id"].as_str().unwrap()).unwrap(),
            receipt["issued_at"].as_str().unwrap(),
            payload,
            previous,
        )
        .unwrap()
    }
}
