mod support;
use nanda_action_gate::{
    Call, evidence,
    state::{Owner, Request, Terms},
};
use nanda_locp::native::{LocpGuard, Registry};
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, load_signer};
use std::{collections::BTreeMap, sync::Arc};
use uuid::Uuid;
fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x00000000000040008000000000000000 + n)
}
fn now() -> i64 {
    chrono::DateTime::parse_from_rfc3339("2026-12-17T21:00:00Z")
        .unwrap()
        .timestamp()
}
fn setup() -> (Owner, Arc<dyn Signer>, Call) {
    let data: Value = serde_json::from_str(include_str!(
        "../../action-gate/tests/reference/action-reference.json"
    ))
    .unwrap();
    let signer: Arc<dyn Signer> = Arc::from(load_signer(SigAlg::Ed25519, &[3; 32]).unwrap());
    let mut owner = Owner::new(id(1), id(2), signer.as_ref(), 3, now() + 3600, now()).unwrap();
    let terms = Terms {
        policy_id: id(6),
        job_id: id(3),
        agent_id: id(4),
        connector_id: id(5),
        flow_id: "f".repeat(32),
        tool: "reserve".into(),
        resources: vec!["qualification-slot".into()],
        max_actions: 3,
        expires_at: now() + 1800,
        executor_epoch: 1,
        required_checks: vec!["locp".into()],
        revoked: false,
    };
    owner
        .put_policy(
            terms,
            serde_json::from_value(data["profile"].clone()).unwrap(),
            now(),
        )
        .unwrap();
    owner
        .adopt(
            id(6),
            data["fences"][0]["receipt"].clone(),
            data["fences"][0]["signature"].as_str().unwrap().into(),
        )
        .unwrap();
    owner
        .prepare(
            id(7),
            id(6),
            Request {
                resource: "qualification-slot".into(),
                quantity: 1,
            },
            now() + 600,
            now(),
        )
        .unwrap();
    Registry::set(&mut owner, support::config(now() + 1800), now()).unwrap();
    let call = Call {
        owner: id(1),
        generic_transport: true,
        http: None,
        agent: id(4),
        connector: id(5),
        endpoint: "https://provider.fixture.invalid/mcp".into(),
        flow: Some("f".repeat(32)),
        tool: "reserve".into(),
        arguments: json!({"resource":"qualification-slot","quantity":1}),
    };
    (owner, signer, call)
}
#[test]
fn live_claim_consumes_nonce_and_commits_original_locp_reference_in_signed_aae() {
    let (mut owner, signer, call) = setup();
    let challenge = Registry::challenge(&mut owner, id(7), id(8), now()).unwrap();
    let (document, disclosures) =
        support::submission(&challenge, now(), BTreeMap::new(), Some(true));
    Registry::submit(
        &mut owner,
        challenge.id,
        document.clone(),
        disclosures,
        now(),
    )
    .unwrap();
    let before = serde_json::to_value(&owner).unwrap();
    owner
        .claim(
            signer.as_ref(),
            &call,
            id(7),
            &json!({}),
            &[Arc::new(LocpGuard)],
            now(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(owner.spent, 1);
    assert!(
        Registry::read(&owner).unwrap().challenges[&challenge.id]
            .consumed_at
            .is_some()
    );
    let envelope = owner.decisions.last().unwrap();
    let reference = &envelope["action"]["params"]["stellarminds.ai.evidence"];
    assert_eq!(reference["digest"], nanda_locp::sha(&document).unwrap());
    assert_eq!(reference["nonce"], challenge.nonce);
    evidence::verify_chain(
        &owner.decisions,
        &signer.public_key_bytes(),
        &owner.owner_id.to_string(),
        owner.decisions.len(),
        owner.head.as_deref(),
    )
    .unwrap();
    let after = serde_json::to_value(&owner).unwrap();
    assert!(
        owner
            .claim(
                signer.as_ref(),
                &call,
                id(7),
                &json!({}),
                &[Arc::new(LocpGuard)],
                now()
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(serde_json::to_value(&owner).unwrap(), after);
    assert_ne!(after, before);
}
#[test]
fn signed_false_quantity_and_needs_review_do_not_permit_an_effect() {
    let (owner, signer, call) = setup();
    let mut false_facts = owner.clone();
    let challenge = Registry::challenge(&mut false_facts, id(7), id(8), now()).unwrap();
    let (doc, disclosures) = support::submission(
        &challenge,
        now(),
        BTreeMap::from([("action.quantity".into(), json!(2))]),
        Some(true),
    );
    assert_eq!(
        Registry::submit(&mut false_facts, challenge.id, doc, disclosures, now())
            .err()
            .unwrap()
            .to_string(),
        "locp_native_fact_mismatch"
    );
    let mut review = owner;
    let challenge = Registry::challenge(&mut review, id(7), id(8), now()).unwrap();
    let (doc, disclosures) = support::submission(&challenge, now(), BTreeMap::new(), None);
    assert_eq!(doc["outcome"], "NEEDS_REVIEW");
    Registry::submit(&mut review, challenge.id, doc, disclosures, now()).unwrap();
    assert_eq!(
        review
            .claim(
                signer.as_ref(),
                &call,
                id(7),
                &json!({}),
                &[Arc::new(LocpGuard)],
                now()
            )
            .unwrap_err(),
        "locp_not_compliant"
    );
    assert_eq!(review.spent, 0);
    assert!(
        Registry::read(&review).unwrap().challenges[&challenge.id]
            .consumed_at
            .is_none()
    );
    let approved = Registry::challenge(&mut review, id(7), id(9), now()).unwrap();
    assert_ne!(approved.nonce, challenge.nonce);
    let (doc, disclosures) = support::submission(&approved, now(), BTreeMap::new(), Some(true));
    Registry::submit(&mut review, approved.id, doc, disclosures, now()).unwrap();
    review
        .claim(
            signer.as_ref(),
            &call,
            id(7),
            &json!({}),
            &[Arc::new(LocpGuard)],
            now(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(review.spent, 1);
}
#[test]
fn changed_policy_revocation_future_stale_and_relabelled_nonce_fail_closed() {
    let (mut owner, signer, call) = setup();
    let first = Registry::challenge(&mut owner, id(7), id(8), now()).unwrap();
    let (doc, disclosures) = support::submission(&first, now(), BTreeMap::new(), Some(true));
    Registry::submit(&mut owner, first.id, doc, disclosures, now()).unwrap();
    Registry::set(&mut owner, support::config(now() + 1700), now()).unwrap();
    assert_eq!(
        owner
            .clone()
            .claim(
                signer.as_ref(),
                &call,
                id(7),
                &json!({}),
                &[Arc::new(LocpGuard)],
                now()
            )
            .unwrap_err(),
        "locp_stale_challenge"
    );
    let next = Registry::challenge(&mut owner, id(7), id(9), now()).unwrap();
    assert_ne!(first.nonce, next.nonce);
    assert_eq!(Registry::read(&owner).unwrap().challenges.len(), 2);
    let (mut doc, disclosures) = support::submission(&next, now(), BTreeMap::new(), Some(true));
    doc["nonce"] = json!(first.nonce);
    assert!(Registry::submit(&mut owner, next.id, doc, disclosures, now()).is_err());
    let (doc, disclosures) = support::submission(&next, now() + 1, BTreeMap::new(), Some(true));
    assert!(Registry::submit(&mut owner, next.id, doc, disclosures, now()).is_err());
    let (doc, disclosures) = support::submission(&next, now() - 61, BTreeMap::new(), Some(true));
    assert!(Registry::submit(&mut owner, next.id, doc, disclosures, now()).is_err());
    let (doc, disclosures) = support::submission(&next, now(), BTreeMap::new(), Some(true));
    Registry::submit(&mut owner, next.id, doc, disclosures, now()).unwrap();
    Registry::revoke(&mut owner).unwrap();
    assert_eq!(
        owner
            .claim(
                signer.as_ref(),
                &call,
                id(7),
                &json!({}),
                &[Arc::new(LocpGuard)],
                now()
            )
            .unwrap_err(),
        "locp_unavailable"
    );
    assert_eq!(owner.spent, 0);
}
