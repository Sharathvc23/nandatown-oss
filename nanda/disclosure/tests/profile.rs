mod support;
use base64::{Engine, engine::general_purpose::STANDARD};
use nanda_disclosure::*;
use nanda_task_evidence::document::{self, Input};
use serde_json::json;
use support::*;
use uuid::Uuid;

#[test]
fn unicode_scalar_spans_and_independent_checker_reject_wrong_even_signed_result() {
    for (text, spans, expected) in [
        ("a🦀e\u{301}Z", vec![[1, 2]], "a[REDACTED]e\u{301}Z"),
        ("秘密", vec![[0, 2]], "[REDACTED]"),
        ("", vec![], ""),
    ] {
        let i = Input {
            data: STANDARD.encode(text),
            spans,
        };
        let mut o = document::redact(&i).unwrap();
        assert_eq!(o.text, expected);
        document::assess(&i, &o).unwrap();
        o.text.push('!');
        o.output_sha256 = nanda_action_gate::digest(o.text.as_bytes())
            .trim_start_matches("sha256:")
            .into();
        let proof = signed(ASSESSMENT, json!({"output":o}), signer(3).as_ref());
        assert!(
            nanda_delegation::verify_signature(
                ASSESSMENT,
                &proof.body,
                &proof.signature,
                &hex::encode(signer(3).public_key_bytes())
            )
            .is_ok()
        );
        assert!(document::assess(&i, &o).is_err());
    }
}
#[test]
fn malformed_spans_bytes_and_noncanonical_inputs_refuse() {
    for spans in [
        vec![[2, 1]],
        vec![[0, 0]],
        vec![[0, 2], [1, 2]],
        vec![[0, 3]],
        vec![[0, 1]; 65],
    ] {
        let i = Input {
            data: STANDARD.encode("ab"),
            spans,
        };
        assert!(document::redact(&i).is_err());
    }
    for data in [
        "YQ".into(),
        "YQ==\n".into(),
        "/w==".into(),
        STANDARD.encode(vec![0; 16_385]),
    ] {
        assert!(
            document::redact(&Input {
                data,
                spans: vec![]
            })
            .is_err()
        );
    }
    for shape in [
        json!({"data":"YQ==","spans":[[-1,1]]}),
        json!({"data":"YQ==","spans":[[false,1]]}),
        json!({"data":"YQ==","spans":[],"extra":true}),
    ] {
        assert!(serde_json::from_value::<Input>(shape).is_err());
    }
}
#[test]
fn separate_disclosure_consent_and_import_replay_preserve_private_preparation() {
    let mut f = Fixture::configured();
    f.offer();
    let reg = Registry::read(&f.owner).unwrap();
    assert!(serde_json::to_string(&reg).unwrap().contains(&f.input.data));
    assert!(
        Registry::export(
            &f.owner,
            f.source_id,
            f.task,
            "missing",
            f.server.as_ref(),
            NOW
        )
        .is_err()
    );
    let p = f.package();
    let report = verify_package(&p, &f.pins(), NOW).unwrap();
    assert_eq!(report["execution_authorized"], false);
    let raw = serde_json::to_vec(&p).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains(CANARY));
    assert!(!String::from_utf8_lossy(&raw).contains(&f.input.data));
    assert!(!String::from_utf8_lossy(&raw).contains("preparation"));
    let plan = Registry::import_plan(&f.owner, f.destination, &p, f.server.as_ref(), NOW).unwrap();
    assert!(plan.replay.is_none());
    Registry::record_import(&mut f.owner, &plan, 1).unwrap();
    let before = serde_json::to_value(&f.owner).unwrap();
    let plan = Registry::import_plan(&f.owner, f.destination, &p, f.server.as_ref(), NOW).unwrap();
    assert_eq!(plan.replay.as_ref().unwrap().version, 1);
    Registry::record_import(&mut f.owner, &plan, 1).unwrap();
    assert_eq!(before, serde_json::to_value(&f.owner).unwrap());
    assert!(Registry::record_import(&mut f.owner, &plan, 2).is_err());
}
#[test]
fn withdrawal_before_registration_is_terminal_and_old_offline_evidence_stays_historical() {
    let mut f = Fixture::configured();
    let p = f.package();
    let withdrawal = f.withdrawal();
    Registry::withdraw(&mut f.owner, f.approved.clone(), withdrawal, NOW).unwrap();
    assert!(
        Registry::register(
            &mut f.owner,
            f.task,
            f.approved.clone(),
            f.server.as_ref(),
            NOW
        )
        .is_err()
    );
    assert!(Registry::import_plan(&f.owner, f.destination, &p, f.server.as_ref(), NOW).is_err());
    assert!(verify_package(&p, &f.pins(), NOW).is_ok());
    let mut f = Fixture::configured();
    f.offer();
    let withdrawal = f.withdrawal();
    Registry::withdraw(&mut f.owner, f.approved.clone(), withdrawal, NOW).unwrap();
    assert!(
        Registry::register(
            &mut f.owner,
            f.task,
            f.approved.clone(),
            f.server.as_ref(),
            NOW
        )
        .is_err()
    );
}
#[test]
fn wrong_recipient_artifact_scope_signature_or_expiry_refuses() {
    let mut f = Fixture::configured();
    let p = f.package();
    assert!(Registry::import_plan(&f.owner, Uuid::new_v4(), &p, f.server.as_ref(), NOW).is_err());
    for field in ["artifact", "source", "consent", "recipient", "control"] {
        let mut bad = p.clone();
        match field {
            "artifact" => bad.artifact.text.push('!'),
            "source" => bad.manifest.signature.push('='),
            "consent" => bad.approval.body["artifact_digest"] = json!("substitution"),
            "recipient" => bad.manifest.body["destination_agent_id"] = json!(Uuid::new_v4()),
            _ => bad.manifest.body["control_plane_id"] = json!(Uuid::new_v4()),
        };
        assert!(verify_package(&bad, &f.pins(), NOW).is_err(), "{field}");
    }
    assert!(verify_package(&p, &f.pins(), NOW + 241).is_err());
    assert!(verify_package(&p, &f.pins(), NOW - 1).is_err());
    assert!(
        Registry::import_plan(&f.owner, f.destination, &p, f.server.as_ref(), NOW + 241).is_err()
    );
}
#[test]
fn live_policy_key_and_task_status_changes_block_import() {
    for change in [
        "source-policy",
        "destination-policy",
        "dispute",
        "withdraw-task",
        "subject-key",
        "source-key",
        "hold",
    ] {
        let mut f = Fixture::configured();
        let p = f.package();
        match change {
            "source-policy" => {
                Registry::policy(&mut f.owner, f.source_id, policy(2, NOW), NOW).unwrap()
            }
            "destination-policy" => {
                Registry::policy(&mut f.owner, f.destination, policy(2, NOW), NOW).unwrap()
            }
            "dispute" => Registry::status(&mut f.owner, f.task, "disputed").unwrap(),
            "withdraw-task" => Registry::status(&mut f.owner, f.task, "withdrawn").unwrap(),
            "subject-key" => Registry::configure(
                &mut f.owner,
                f.control,
                Subject {
                    public_key: hex::encode(signer(32).public_key_bytes()),
                    revision: 2,
                    expires_at: NOW + 900,
                    revoked: false,
                },
                NOW,
            )
            .unwrap(),
            "source-key" => {
                nanda_delegation::Registry::holder(
                    &mut f.owner,
                    f.source_id,
                    hex::encode(signer(22).public_key_bytes()),
                    NOW + 900,
                    false,
                    NOW,
                )
                .unwrap();
            }
            _ => f.owner.recovery_hold = true,
        };
        assert!(
            Registry::import_plan(&f.owner, f.destination, &p, f.server.as_ref(), NOW).is_err(),
            "{change}"
        );
        assert!(verify_package(&p, &f.pins(), NOW).is_ok());
    }
}
#[test]
fn source_and_destination_locp_are_verified_and_replayed_not_caller_verdicts() {
    let mut f = Fixture::configured();
    let mut bad = policy(2, NOW);
    bad.policy["conditions"][0]["value"] = json!(false);
    assert!(Registry::policy(&mut f.owner, f.destination, bad, NOW).is_err());
    let mut bad = policy(2, NOW);
    bad.signature["sig"] = json!("00".repeat(64));
    assert!(Registry::policy(&mut f.owner, f.source_id, bad, NOW).is_err());
    let mut blocked = policy(2, NOW);
    blocked.revoked = true;
    Registry::policy(&mut f.owner, f.destination, blocked, NOW).unwrap();
    assert!(
        Registry::offer(
            &mut f.owner,
            f.source_id,
            f.preparation,
            f.manifest.clone(),
            f.server.as_ref(),
            NOW
        )
        .is_err()
    );
}
#[test]
fn explicit_cose_profile_round_trip_refuses_task_type_and_recursively_contains_no_canary() {
    let mut f = Fixture::configured();
    let p = f.package();
    let encoded = export_cose(&p, f.control, f.server.as_ref()).unwrap();
    let did = sm_signing::did_key(sm_signing::SigAlg::Ed25519, &f.server.public_key_bytes());
    let pin = nanda_evidence_signing::PinnedKey::new(
        f.control.to_string(),
        format!("{did}#{}", did.trim_start_matches("did:key:")),
        did,
        f.server.public_key_bytes(),
    )
    .unwrap();
    assert!(
        pin.verify_cose(&f.control.to_string(), &encoded, None)
            .is_err()
    );
    let decoded = pin
        .verify_disclosure_cose(&f.control.to_string(), &encoded, None)
        .unwrap();
    let unpacked: Package = serde_json::from_slice(decoded.payload()).unwrap();
    verify_package(&unpacked, &f.pins(), NOW).unwrap();
    assert!(!String::from_utf8_lossy(decoded.payload()).contains(CANARY));
    assert!(!String::from_utf8_lossy(&encoded).contains(CANARY));
    let task = pin
        .export_cose(&f.control.to_string(), decoded.payload(), f.server.as_ref())
        .unwrap();
    assert!(
        pin.verify_disclosure_cose(&f.control.to_string(), &task, None)
            .is_err()
    );
}
