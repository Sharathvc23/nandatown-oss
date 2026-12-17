mod support;
use nanda_action_gate::{evidence, state::Guard};
use nanda_delegation::{DelegationGuard, RECEIPT, Registry, verify_signature};
use serde_json::json;
use std::sync::Arc;
use support::{Fixture, NOW, id};
fn guards() -> Vec<Arc<dyn Guard>> {
    vec![Arc::new(DelegationGuard)]
}
#[test]
fn proposal_is_inactive_idempotent_and_needs_fence_then_owner_activation() {
    let mut f = Fixture::new(3);
    let terms = f.terms(id(100), id(200), id(5));
    let signed = f.signed(&terms);
    let proposal = Registry::propose(&mut f.owner, signed.clone(), f.signer.as_ref(), NOW).unwrap();
    assert_eq!(proposal.phase, "proposed");
    assert_eq!(
        proposal.proposal_receipt.body["execution_authorized"],
        false
    );
    let before = serde_json::to_value(&f.owner).unwrap();
    Registry::propose(&mut f.owner, signed, f.signer.as_ref(), NOW).unwrap();
    assert_eq!(serde_json::to_value(&f.owner).unwrap(), before);
    assert!(Registry::activate(&mut f.owner, id(200), f.signer.as_ref(), NOW).is_err());
    f.fence(id(200));
    f.prepare(id(200), id(300));
    let call = f.call(id(200), id(300), "fixture-jti-000001");
    assert!(
        f.owner
            .claim(
                f.signer.as_ref(),
                &call,
                id(300),
                &json!({}),
                &guards(),
                NOW
            )
            .is_err()
    );
    assert_eq!(f.owner.spent, 0);
    let activated = Registry::activate(&mut f.owner, id(200), f.signer.as_ref(), NOW).unwrap();
    let receipt = activated.activation_receipt.unwrap();
    verify_signature(
        RECEIPT,
        &receipt.body,
        &receipt.signature,
        &f.owner.signing_public,
    )
    .unwrap();
    f.owner
        .claim(
            f.signer.as_ref(),
            &call,
            id(300),
            &json!({}),
            &guards(),
            NOW,
        )
        .unwrap()
        .unwrap();
    assert_eq!(f.owner.spent, 1);
    assert_eq!(f.owner.policies[&id(100)].spent, 1);
    assert_eq!(f.owner.policies[&id(200)].spent, 1);
    assert_eq!(Registry::read(&f.owner).unwrap().proofs.len(), 1);
    let after = serde_json::to_value(&f.owner).unwrap();
    assert!(
        f.owner
            .claim(
                f.signer.as_ref(),
                &call,
                id(300),
                &json!({}),
                &guards(),
                NOW
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(serde_json::to_value(&f.owner).unwrap(), after);
    evidence::verify_chain(
        &f.owner.decisions,
        &f.signer.public_key_bytes(),
        &f.owner.owner_id.to_string(),
        f.owner.decisions.len(),
        f.owner.head.as_deref(),
    )
    .unwrap();
    assert!(f.owner.decisions.last().unwrap()["action"]["params"]["nanda.delegation"]["delegation_digest"].is_string());
}
#[test]
fn bearer_without_holder_proof_and_method_path_body_token_substitution_refuse() {
    let mut f = Fixture::new(3);
    f.child(id(100), id(200), id(5));
    f.prepare(id(200), id(300));
    let valid = f.call(id(200), id(300), "fixture-jti-000001");
    let mut bads = vec![];
    let mut c = valid.clone();
    c.http = None;
    bads.push(c);
    let mut c = valid.clone();
    c.http.as_mut().unwrap().proof = None;
    bads.push(c);
    let mut c = valid.clone();
    c.http.as_mut().unwrap().method = "GET".into();
    bads.push(c);
    let mut c = valid.clone();
    c.http.as_mut().unwrap().path = "/api/mcp?other=1".into();
    bads.push(c);
    let mut c = valid.clone();
    c.http.as_mut().unwrap().body_digest = "0".repeat(64);
    bads.push(c);
    let mut c = valid.clone();
    c.http.as_mut().unwrap().token_digest = "0".repeat(64);
    bads.push(c);
    for c in bads {
        let mut attempt = f.owner.clone();
        assert!(
            attempt
                .claim(f.signer.as_ref(), &c, id(300), &json!({}), &guards(), NOW)
                .is_err()
        );
        assert_eq!(attempt.spent, 0);
        assert!(Registry::read(&attempt).unwrap().proofs.is_empty());
    }
    f.owner
        .claim(
            f.signer.as_ref(),
            &valid,
            id(300),
            &json!({}),
            &guards(),
            NOW,
        )
        .unwrap();
    let mut without = valid;
    without.http = None;
    assert!(
        f.owner
            .claim(
                f.signer.as_ref(),
                &without,
                id(300),
                &json!({}),
                &guards(),
                NOW
            )
            .is_err()
    );
}
#[test]
fn siblings_share_ancestor_allowance_and_jti_cannot_be_reused_for_another_operation() {
    let mut f = Fixture::new(1);
    f.child(id(100), id(200), id(5));
    f.child(id(100), id(201), id(6));
    f.prepare(id(200), id(300));
    f.prepare(id(201), id(301));
    let call = f.call(id(200), id(300), "fixture-jti-000001");
    f.owner
        .claim(
            f.signer.as_ref(),
            &call,
            id(300),
            &json!({}),
            &guards(),
            NOW,
        )
        .unwrap();
    let reused = f.call(id(201), id(301), "fixture-jti-000001");
    assert_eq!(
        f.owner
            .clone()
            .claim(
                f.signer.as_ref(),
                &reused,
                id(301),
                &json!({}),
                &guards(),
                NOW
            )
            .unwrap_err(),
        "holder_proof_replay"
    );
    let next = f.call(id(201), id(301), "fixture-jti-000002");
    assert_eq!(
        f.owner
            .claim(
                f.signer.as_ref(),
                &next,
                id(301),
                &json!({}),
                &guards(),
                NOW
            )
            .unwrap_err(),
        "delegation_ancestor_budget"
    );
    assert_eq!(f.owner.spent, 1);
    assert_eq!(f.owner.policies[&id(100)].spent, 1);
    assert_eq!(f.owner.policies[&id(201)].spent, 0);
    assert_eq!(Registry::read(&f.owner).unwrap().proofs.len(), 1);
}
#[test]
fn ancestor_withdrawal_key_rotation_and_recovery_invalidate_live_children() {
    let mut f = Fixture::new(3);
    f.child(id(100), id(200), id(5));
    f.child(id(200), id(201), id(6));
    f.prepare(id(201), id(300));
    let call = f.call(id(201), id(300), "fixture-jti-000001");
    let mut withdrawn = f.owner.clone();
    Registry::withdraw(&mut withdrawn, id(200), f.signer.as_ref(), NOW).unwrap();
    assert!(
        withdrawn
            .claim(
                f.signer.as_ref(),
                &call,
                id(300),
                &json!({}),
                &guards(),
                NOW
            )
            .is_err()
    );
    let mut rotated = f.owner.clone();
    Registry::holder(
        &mut rotated,
        id(4),
        hex::encode(
            sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[99; 32])
                .unwrap()
                .public_key_bytes(),
        ),
        NOW + 3500,
        false,
        NOW,
    )
    .unwrap();
    assert!(
        rotated
            .claim(
                f.signer.as_ref(),
                &call,
                id(300),
                &json!({}),
                &guards(),
                NOW
            )
            .is_err()
    );
    let mut revoked = f.owner.clone();
    let mut terms = revoked.policies[&id(100)].terms.clone();
    terms.revoked = true;
    let profile = revoked.policies[&id(100)].profile.clone();
    revoked.put_policy(terms, profile, NOW).unwrap();
    assert!(
        revoked
            .claim(
                f.signer.as_ref(),
                &call,
                id(300),
                &json!({}),
                &guards(),
                NOW
            )
            .is_err()
    );
    f.owner.begin_recovery().unwrap();
    assert!(
        f.owner
            .claim(
                f.signer.as_ref(),
                &call,
                id(300),
                &json!({}),
                &guards(),
                NOW
            )
            .is_err()
    );
}
#[test]
fn signed_scope_nonce_lifetime_and_depth_bounds_refuse() {
    let f = Fixture::new(3);
    let base = f.terms(id(100), id(200), id(5));
    let mut bads = vec![];
    let mut t = base.clone();
    t.scope.resources.push("outside".into());
    bads.push(t);
    let mut t = base.clone();
    t.expires_at = NOW + 3601;
    bads.push(t);
    let mut t = base.clone();
    t.task.reservation_request.quantity = 2;
    bads.push(t);
    let mut t = base.clone();
    t.scope.resources = vec!["slot-a".into(); 33];
    bads.push(t);
    for terms in bads {
        let mut owner = f.owner.clone();
        assert!(Registry::propose(&mut owner, f.signed(&terms), f.signer.as_ref(), NOW).is_err());
        assert!(!owner.policies.contains_key(&id(200)));
    }
    let mut conflict = f.owner.clone();
    Registry::propose(&mut conflict, f.signed(&base), f.signer.as_ref(), NOW).unwrap();
    let mut changed = base;
    changed.task.title = "different".into();
    assert_eq!(
        Registry::propose(&mut conflict, f.signed(&changed), f.signer.as_ref(), NOW)
            .err()
            .unwrap(),
        "delegation_nonce_conflict"
    );
    let mut deep = Fixture::new(3);
    let mut parent = id(100);
    for depth in 1..=5 {
        let child = id(200 + depth);
        deep.child(parent, child, id(4 + depth));
        parent = child;
    }
    let too_deep = deep.terms(parent, id(250), id(10));
    let signed = deep.signed(&too_deep);
    assert_eq!(
        Registry::propose(&mut deep.owner, signed, deep.signer.as_ref(), NOW)
            .err()
            .unwrap(),
        "delegation_depth"
    );
}

#[test]
fn malformed_noncanonical_proof_and_signed_task_substitution_refuse() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut f = Fixture::new(3);
    f.child(id(100), id(200), id(5));
    f.prepare(id(200), id(300));
    let mut call = f.call(id(200), id(300), "fixture-jti-000001");
    let proof = call.http.as_ref().unwrap().proof.as_ref().unwrap().clone();
    let (payload, sig) = proof.split_once('.').unwrap();
    let raw = URL_SAFE_NO_PAD.decode(payload).unwrap();
    let spaced = format!(" {} ", std::str::from_utf8(&raw).unwrap());
    call.http.as_mut().unwrap().proof = Some(format!("{}.{}", URL_SAFE_NO_PAD.encode(spaced), sig));
    assert!(
        f.owner
            .claim(
                f.signer.as_ref(),
                &call,
                id(300),
                &json!({}),
                &guards(),
                NOW
            )
            .is_err()
    );
    assert_eq!(f.owner.spent, 0);
    // An authentic parent can grant a wider resource scope, while the signed
    // concrete task still prevents the child from choosing another effect.
    let mut scoped = Fixture::new(3);
    let mut terms = scoped.terms(id(100), id(201), id(6));
    terms.scope.resources.push("slot-b".into());
    let signed = scoped.signed(&terms);
    Registry::propose(&mut scoped.owner, signed, scoped.signer.as_ref(), NOW).unwrap();
    scoped.fence(id(201));
    Registry::activate(&mut scoped.owner, id(201), scoped.signer.as_ref(), NOW).unwrap();
    scoped
        .owner
        .prepare(
            id(301),
            id(201),
            nanda_action_gate::state::Request {
                resource: "slot-b".into(),
                quantity: 1,
            },
            NOW + 300,
            NOW,
        )
        .unwrap();
    let call = scoped.call(id(201), id(301), "fixture-jti-000002");
    assert_eq!(
        scoped
            .owner
            .claim(
                scoped.signer.as_ref(),
                &call,
                id(301),
                &json!({}),
                &guards(),
                NOW
            )
            .unwrap_err(),
        "delegation_task_binding"
    );
    assert_eq!(scoped.owner.spent, 0);
}
