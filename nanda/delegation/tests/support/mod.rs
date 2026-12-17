//! Public fixture seeds; independent provider ES256 keys remain only in memory.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nanda_action_gate::{
    Call, HttpContext, canonical, digest,
    provider::{Key, Profile},
    state::{Owner, Request, Terms},
};
use nanda_delegation::{
    DELEGATION, Delegation, PROOF, Registry, RequestProof, Scope, Signed, Task, request_proof, sign,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::json;
use sm_signing::{SigAlg, Signer, load_signer};
use std::{collections::BTreeMap, sync::Arc};
use uuid::Uuid;
pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x00000000000040008000000000000000 + n)
}
pub const NOW: i64 = 1_800_000_000;
pub struct Fixture {
    pub owner: Owner,
    pub signer: Arc<dyn Signer>,
    pub holders: BTreeMap<Uuid, Arc<dyn Signer>>,
    provider: EcdsaKeyPair,
}
impl Fixture {
    pub fn new(root_max: u64) -> Self {
        let rng = SystemRandom::new();
        let pkcs = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let provider =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs.as_ref(), &rng)
                .unwrap();
        let p = provider.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(&p[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&p[33..]);
        let kid = URL_SAFE_NO_PAD.encode(
            hex::decode(digest(
                &canonical(&json!({"kty":"EC","crv":"P-256","x":x,"y":y})).unwrap(),
            ))
            .unwrap(),
        );
        let profile = Profile {
            endpoint: "https://provider.fixture.invalid/mcp".into(),
            profile_id: "delegation-fixture".into(),
            profile_version: "1".into(),
            profile_digest: digest(b"delegation-fixture"),
            provider_id: "fixture".into(),
            environment_id: "local".into(),
            resource_scope: "slots".into(),
            covered_path: "reserve".into(),
            key: Key {
                kty: "EC".into(),
                crv: "P-256".into(),
                x,
                y,
                kid,
            },
        };
        let signer: Arc<dyn Signer> = Arc::from(load_signer(SigAlg::Ed25519, &[3; 32]).unwrap());
        let mut owner = Owner::new(id(1), id(2), signer.as_ref(), 8, NOW + 3600, NOW).unwrap();
        owner
            .put_policy(
                Terms {
                    policy_id: id(100),
                    job_id: id(101),
                    agent_id: id(4),
                    connector_id: id(9),
                    flow_id: "f".repeat(32),
                    tool: "reserve".into(),
                    resources: vec!["slot-a".into(), "slot-b".into()],
                    max_actions: root_max,
                    expires_at: NOW + 3600,
                    executor_epoch: 1,
                    required_checks: vec![],
                    revoked: false,
                },
                profile,
                NOW,
            )
            .unwrap();
        let mut holders = BTreeMap::new();
        for n in 4..=12 {
            let key: Arc<dyn Signer> =
                Arc::from(load_signer(SigAlg::Ed25519, &[(n + 17) as u8; 32]).unwrap());
            Registry::holder(
                &mut owner,
                id(n),
                hex::encode(key.public_key_bytes()),
                NOW + 3600,
                false,
                NOW,
            )
            .unwrap();
            holders.insert(id(n), key);
        }
        let mut f = Self {
            owner,
            signer,
            holders,
            provider,
        };
        f.fence(id(100));
        f
    }
    pub fn fence(&mut self, policy: Uuid) {
        let p = &self.owner.policies[&policy];
        let mut body = json!({"schema_version":"0.1.0-draft","kind":"fence_adoption_receipt","receipt_id":Uuid::new_v4(),"profile":{"profile_id":p.profile.profile_id,"profile_version":p.profile.profile_version,"profile_digest":p.profile.profile_digest},"scope":{"owner_id":self.owner.owner_id,"tenant_id":self.owner.tenant_id,"job_id":p.terms.job_id,"provider_id":p.profile.provider_id,"environment_id":p.profile.environment_id,"resource_scope":p.profile.resource_scope,"covered_paths":[p.profile.covered_path]},"adopted":{"executor_epoch":p.terms.executor_epoch,"recovery_generation":self.owner.recovery_generation},"sealed_through_executor_epoch":p.retired_epoch,"provider_sequence":p.last_receipt_sequence+1,"issued_at":"2026-12-17T21:00:00Z","sealing":"sealed","sealed_occurrences":[],"negative_result_complete":true,"attestation":{"format":"provider_signature","reference":p.profile.key.kid}});
        body["receipt_digest"] = json!(digest(&canonical(&body).unwrap()));
        let header = URL_SAFE_NO_PAD.encode(
            canonical(&json!({"alg":"ES256","kid":p.profile.key.kid,"typ":"JOSE"})).unwrap(),
        );
        let input = format!(
            "{header}.{}",
            URL_SAFE_NO_PAD.encode(canonical(&body).unwrap())
        );
        let signature = self
            .provider
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap();
        self.owner
            .adopt(
                policy,
                body,
                format!("{header}..{}", URL_SAFE_NO_PAD.encode(signature.as_ref())),
            )
            .unwrap();
    }
    pub fn terms(&self, parent: Uuid, child: Uuid, agent: Uuid) -> Delegation {
        let p = &self.owner.policies[&parent];
        let r = Registry::read(&self.owner).unwrap();
        Delegation {
            format: DELEGATION.into(),
            owner_id: self.owner.owner_id,
            tenant_id: self.owner.tenant_id,
            parent_policy_id: parent,
            parent_agent_id: p.terms.agent_id,
            parent_key_revision: r.holders[&p.terms.agent_id].revision,
            parent_epoch: p.terms.executor_epoch,
            parent_policy_revision: p.revision,
            child_policy_id: child,
            child_job_id: Uuid::from_u128(child.as_u128() + 1000),
            child_agent_id: agent,
            child_key_revision: r.holders[&agent].revision,
            flow_id: p.terms.flow_id.clone(),
            scope: Scope {
                resources: vec!["slot-a".into()],
                actions: vec!["reservation:create".into()],
            },
            task: Task {
                title: "Reserve one fixture slot".into(),
                reservation_request: Request {
                    resource: "slot-a".into(),
                    quantity: 1,
                },
            },
            issued_at: NOW,
            expires_at: NOW + 600,
            recovery_generation: self.owner.recovery_generation,
            nonce: child.simple().to_string(),
        }
    }
    pub fn signed(&self, terms: &Delegation) -> Signed {
        let body = serde_json::to_value(terms).unwrap();
        Signed {
            signature: sign(
                DELEGATION,
                &body,
                self.holders[&terms.parent_agent_id].as_ref(),
            )
            .unwrap(),
            body,
        }
    }
    pub fn child(&mut self, parent: Uuid, child: Uuid, agent: Uuid) {
        let terms = self.terms(parent, child, agent);
        let signed = self.signed(&terms);
        Registry::propose(&mut self.owner, signed, self.signer.as_ref(), NOW).unwrap();
        self.fence(child);
        Registry::activate(&mut self.owner, child, self.signer.as_ref(), NOW).unwrap();
    }
    pub fn prepare(&mut self, policy: Uuid, op: Uuid) {
        self.owner
            .prepare(
                op,
                policy,
                Request {
                    resource: "slot-a".into(),
                    quantity: 1,
                },
                NOW + 300,
                NOW,
            )
            .unwrap();
    }
    pub fn call(&self, policy: Uuid, op: Uuid, jti: &str) -> Call {
        let p = &self.owner.policies[&policy];
        let key = &self.holders[&p.terms.agent_id];
        let r = Registry::read(&self.owner).unwrap();
        let request = &self.owner.operations[&op].request;
        let rpc = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fixture__reserve","arguments":{"resource":request.resource,"quantity":request.quantity,"_nanda_action":{"operation_id":op}}}});
        let body_digest = digest(&canonical(&rpc).unwrap());
        let token_digest = digest(b"intentionally-public-native-test-credential");
        let proof = RequestProof {
            format: PROOF.into(),
            owner_id: self.owner.owner_id,
            tenant_id: self.owner.tenant_id,
            agent_id: p.terms.agent_id,
            policy_id: policy,
            flow_id: p.terms.flow_id.clone(),
            key_revision: r.holders[&p.terms.agent_id].revision,
            executor_epoch: p.terms.executor_epoch,
            recovery_generation: self.owner.recovery_generation,
            htm: "POST".into(),
            htu: "/api/mcp".into(),
            body_sha256: body_digest.clone(),
            ath: token_digest.clone(),
            iat: NOW,
            jti: jti.into(),
        };
        Call {
            owner: self.owner.owner_id,
            generic_transport: true,
            agent: p.terms.agent_id,
            connector: p.terms.connector_id,
            endpoint: p.profile.endpoint.clone(),
            flow: Some(p.terms.flow_id.clone()),
            tool: p.terms.tool.clone(),
            arguments: serde_json::to_value(request).unwrap(),
            http: Some(HttpContext {
                method: "POST".into(),
                path: "/api/mcp".into(),
                body_digest,
                token_digest,
                proof: Some(request_proof(&proof, key.as_ref()).unwrap()),
            }),
        }
    }
}
