#![allow(dead_code)]
use base64::{Engine, engine::general_purpose::STANDARD};
use nanda_action_gate::{canonical, state::Owner};
use nanda_delegation::{Signed, sign};
use nanda_disclosure::*;
use nanda_task_evidence::document::{Input, redact};
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, load_signer};
use std::collections::BTreeMap;
use uuid::Uuid;
pub const NOW: i64 = 1_800_000_000;
pub const CANARY: &str = "SYNTHETIC_PRIVATE_CANARY_4e27";
pub fn signer(seed: u8) -> Box<dyn Signer> {
    load_signer(SigAlg::Ed25519, &[seed; 32]).unwrap()
}
pub fn signed(domain: &str, body: Value, key: &dyn Signer) -> Signed {
    Signed {
        signature: sign(domain, &body, key).unwrap(),
        body,
    }
}
pub fn policy(revision: u64, now: i64) -> TransferPolicy {
    let key = signer(11);
    let body = json!({"rule_id":"native-disclosure","agency":"fixture","cfr_reference":"fixture","version":"1","effective_date":"2020-01-01","conditions":[{"field":"transfer.redacted","operator":"==","value":true},{"field":"transfer.quantity","operator":"==","value":1}]});
    let hash = nanda_locp::sha(&body).unwrap();
    let signature = hex::encode(
        key.sign(
            &canonical(
                &json!({"purpose":"locp-policy/1","authority":"fixture","policy_hash":hash}),
            )
            .unwrap(),
        )
        .unwrap(),
    );
    TransferPolicy {
        revision,
        authorities: BTreeMap::from([("fixture".into(), hex::encode(key.public_key_bytes()))]),
        policy: body,
        signature: json!({"authority":"fixture","policy_hash":hash,"sig":signature}),
        expires_at: now + 900,
        revoked: false,
    }
}
pub struct Fixture {
    pub now: i64,
    pub owner: Owner,
    pub server: Box<dyn Signer>,
    pub source: Box<dyn Signer>,
    pub subject: Box<dyn Signer>,
    pub source_id: Uuid,
    pub destination: Uuid,
    pub control: Uuid,
    pub preparation: Uuid,
    pub task: Uuid,
    pub input: Input,
    pub output: nanda_task_evidence::document::Output,
    pub manifest: Signed,
    pub approved: Signed,
}
impl Fixture {
    pub fn configured() -> Self {
        Self::for_ids(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            NOW,
        )
    }
    pub fn for_ids(
        owner: Uuid,
        tenant: Uuid,
        source_id: Uuid,
        destination: Uuid,
        now: i64,
    ) -> Self {
        let server = signer(3);
        let source = signer(21);
        let subject = signer(31);
        let control = Uuid::new_v4();
        let preparation = Uuid::new_v4();
        let task = Uuid::new_v4();
        let mut owner = Owner::new(owner, tenant, server.as_ref(), 10, now + 1000, now).unwrap();
        nanda_delegation::Registry::holder(
            &mut owner,
            source_id,
            hex::encode(source.public_key_bytes()),
            now + 900,
            false,
            now,
        )
        .unwrap();
        Registry::configure(
            &mut owner,
            control,
            Subject {
                public_key: hex::encode(subject.public_key_bytes()),
                revision: 1,
                expires_at: now + 900,
                revoked: false,
            },
            now,
        )
        .unwrap();
        Registry::policy(&mut owner, source_id, policy(1, now), now).unwrap();
        Registry::policy(&mut owner, destination, policy(1, now), now).unwrap();
        let text = format!("Public 🦀 {CANARY} end");
        let input = Input {
            data: STANDARD.encode(text.as_bytes()),
            spans: vec![[9, 9 + CANARY.chars().count()]],
        };
        let output = redact(&input).unwrap();
        assert!(!output.text.contains(CANARY));
        let m = Manifest {
            format: MANIFEST.into(),
            control_plane_id: control,
            owner_id: owner.owner_id,
            tenant_id: tenant,
            subject_id: owner.owner_id,
            source_agent_id: source_id,
            destination_agent_id: destination,
            source_key_revision: 1,
            subject_key_revision: 1,
            disclosure_task_id: task,
            artifact_digest: Artifact::from_output(&output).digest().unwrap(),
            source_policy_revision: 1,
            destination_policy_revision: 1,
            nonce: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            issued_at: now,
            expires_at: now + 240,
        };
        let body = serde_json::to_value(m).unwrap();
        let manifest = signed(MANIFEST, body.clone(), source.as_ref());
        let approval = Approval {
            format: APPROVAL.into(),
            owner_id: owner.owner_id,
            subject_key_revision: 1,
            manifest_digest: nanda_action_gate::digest(&canonical(&body).unwrap()),
            artifact_digest: body["artifact_digest"].as_str().unwrap().into(),
            nonce: body["nonce"].as_str().unwrap().into(),
            issued_at: now,
            expires_at: now + 240,
        };
        let approved = signed(
            APPROVAL,
            serde_json::to_value(approval).unwrap(),
            subject.as_ref(),
        );
        Self {
            now,
            owner,
            server,
            source,
            subject,
            source_id,
            destination,
            control,
            preparation,
            task,
            input,
            output,
            manifest,
            approved,
        }
    }
    pub fn offer(&mut self) {
        Registry::prepare(
            &mut self.owner,
            self.source_id,
            self.preparation,
            self.input.clone(),
            self.output.clone(),
            self.server.as_ref(),
            self.now,
        )
        .unwrap();
        Registry::offer(
            &mut self.owner,
            self.source_id,
            self.preparation,
            self.manifest.clone(),
            self.server.as_ref(),
            self.now,
        )
        .unwrap();
    }
    pub fn package(&mut self) -> Package {
        self.offer();
        let c = Registry::register(
            &mut self.owner,
            self.task,
            self.approved.clone(),
            self.server.as_ref(),
            self.now,
        )
        .unwrap();
        Registry::export(
            &self.owner,
            self.source_id,
            self.task,
            &c,
            self.server.as_ref(),
            self.now,
        )
        .unwrap()
    }
    pub fn pins(&self) -> Pins {
        Pins {
            control_plane_id: self.control,
            owner_id: self.owner.owner_id,
            tenant_id: self.owner.tenant_id,
            subject_id: self.owner.owner_id,
            source_agent_id: self.source_id,
            destination_agent_id: self.destination,
            source_key_revision: 1,
            subject_key_revision: 1,
            source_public_key: hex::encode(self.source.public_key_bytes()),
            subject_public_key: hex::encode(self.subject.public_key_bytes()),
            server_public_key: hex::encode(self.server.public_key_bytes()),
        }
    }
    pub fn withdrawal(&self) -> Signed {
        signed(
            WITHDRAWAL,
            json!({"format":WITHDRAWAL,"owner_id":self.owner.owner_id,"approval_digest":nanda_action_gate::digest(&canonical(&serde_json::to_value(&self.approved).unwrap()).unwrap()),"subject_key_revision":1,"issued_at":self.now}),
            self.subject.as_ref(),
        )
    }
}
