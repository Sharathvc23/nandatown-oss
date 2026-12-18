mod support;
use nanda_action_gate::{canonical, evidence, state::Guard};
use nanda_earned_scope::{
    EarnedScopeGuard, Event, FRESH, Level, Mode, Registry, Stratum, TestKind, TicketKind, WINDOW,
    stats,
};
use nanda_task_evidence::attestation;
use serde_json::json;
use support::*;
use uuid::Uuid;

#[test]
fn probation_requires_native_approval_and_supervised_work_cannot_be_laundered() {
    let mut f = Fixture::new();
    let op = f.prepare("qualification-slot");
    let original = canonical(&json!(f.owner)).unwrap();
    assert_eq!(f.claim(op), Err("earned_probation"));
    assert_eq!(canonical(&json!(f.owner)).unwrap(), original);
    Registry::record_block(
        &mut f.owner,
        op,
        "earned_probation",
        f.signer.as_ref(),
        f.now,
    )
    .unwrap();
    assert_eq!(f.scope().tickets[0].kind, TicketKind::GuardBlock);
    Registry::approve(&mut f.owner, op, f.now).unwrap();
    f.claim(op).unwrap().unwrap();
    f.outcome(op, false);
    assert_eq!(f.scope().outcomes[0].mode, Mode::Supervised);
    assert_eq!(f.scope().level, Level::L0);
    let signed = f.owner.decisions.last().unwrap();
    assert_eq!(
        signed["action"]["params"]["nanda.earned-scope"]["mode"],
        "supervised"
    );
    evidence::verify(
        signed,
        &f.signer.public_key_bytes(),
        &f.owner.owner_id.to_string(),
        None,
    )
    .unwrap();
    let before = f.owner.revision;
    assert_eq!(f.claim(op), Ok(None));
    assert_eq!(f.owner.revision, before);
    let mut forged = f.receipt(
        f.cp.as_ref(),
        Event::Outcome {
            operation_id: op,
            severe: false,
        },
    );
    forged["action"]["machine_payload"]["mode"] = json!("autonomous");
    let payload = forged["action"]["machine_payload"].clone();
    let head = f.registry().heads[&did(f.cp.as_ref())].link.clone();
    forged = f.reissue(f.cp.as_ref(), &forged, payload, Some(&head));
    assert_eq!(f.ingest(forged), Err("earned_observation"));
}

#[test]
fn duplicate_equivocated_reordered_and_rebound_receipts_do_not_count() {
    let mut f = Fixture::new();
    let t = f.test(TestKind::Proctor, Stratum::Routine);
    let key = f.proctors[0].clone();
    let receipt = f.receipt(
        key.as_ref(),
        Event::Score {
            task_id: t.id,
            severe: false,
            confidence_bps: 9900,
        },
    );
    f.ingest(receipt.clone()).unwrap();
    let before = f.owner.revision;
    assert_eq!(f.ingest(receipt.clone()), Ok(false));
    assert_eq!(f.owner.revision, before);
    let mut payload = receipt["action"]["machine_payload"].clone();
    payload["event"]["severe"] = json!(true);
    let equivocation = f.reissue(key.as_ref(), &receipt, payload, None);
    assert_eq!(f.ingest(equivocation), Err("earned_receipt_conflict"));
    let t2 = f.test(TestKind::Proctor, Stratum::Routine);
    let valid = f.receipt(
        key.as_ref(),
        Event::Score {
            task_id: t2.id,
            severe: false,
            confidence_bps: 9900,
        },
    );
    let payload = valid["action"]["machine_payload"].clone();
    assert_eq!(
        f.ingest(f.reissue(key.as_ref(), &valid, payload.clone(), None)),
        Err("earned_receipt_chain")
    );
    let head = f.registry().heads[&did(key.as_ref())].link.clone();
    let mut wrong = payload.clone();
    wrong["playbook_digest"] = json!("f".repeat(64));
    assert_eq!(
        f.ingest(f.reissue(key.as_ref(), &valid, wrong, Some(&head))),
        Err("earned_playbook_binding")
    );
    let mut wrong = payload;
    wrong["sequence"] = json!(3);
    assert_eq!(
        f.ingest(f.reissue(key.as_ref(), &valid, wrong, Some(&head))),
        Err("earned_receipt_chain")
    );
    let mut tampered = valid.clone();
    tampered["action"]["machine_payload"]["event"]["severe"] = json!(true);
    assert_eq!(f.ingest(tampered), Err("receipt_signature"));
    f.ingest(valid).unwrap();
    assert_eq!(f.scope().tests[&t2.id].votes.len(), 1);
}

#[test]
fn proctor_success_and_fabricated_reviews_cannot_replace_counterparty_work() {
    let mut f = Fixture::new();
    f.proctor_trials(54, &[false, false, false]);
    assert_eq!(f.scope().level, Level::L0);
    let op = f.action(true, "qualification-slot");
    for key in [f.signer.clone(), signer(10), f.proctors[0].clone()] {
        let receipt = f.receipt(
            key.as_ref(),
            Event::Outcome {
                operation_id: op,
                severe: false,
            },
        );
        assert_eq!(f.ingest(receipt), Err("earned_counterparty"));
    }
    for _ in 0..20 {
        let op = f.action(true, "qualification-slot");
        f.outcome(op, true);
    }
    assert_eq!(f.scope().level, Level::L0);
    assert!(
        f.scope()
            .tickets
            .iter()
            .any(|t| t.kind == TicketKind::StreamGap)
    );
}

#[test]
fn honest_agents_earn_bounded_trials_then_l2_and_sleepers_are_demoted() {
    let mut f = Fixture::new();
    f.earn_l1();
    assert_eq!(f.scope().level, Level::L1);
    let boundary = f.prepare("boundary-slot");
    assert_eq!(f.claim(boundary), Err("earned_boundary_requires_approval"));
    for day in 0..15 {
        f.now = NOW + day * 86_400;
        for _ in 0..4 {
            let op = f.action(false, "qualification-slot");
            f.outcome(op, false);
        }
    }
    assert_eq!(f.scope().level, Level::L2);
    let mut stale = f.clone();
    stale.now += FRESH + 1;
    let stale_op = stale.prepare("qualification-slot");
    assert_eq!(stale.claim(stale_op), Err("earned_probation"));
    let op = f.action(false, "boundary-slot");
    f.outcome(op, false);
    for _ in 0..4 {
        let op = f.action(false, "qualification-slot");
        f.outcome(op, true);
    }
    assert!(f.scope().suspended);
    assert_eq!(f.scope().level, Level::L0);
    let op = f.prepare("qualification-slot");
    assert_eq!(f.claim(op), Err("earned_probation"));
    // A demotion does not erase history or the owner's native action exposure.
    assert!(f.owner.spent >= 125);
    assert!(f.registry().receipts.len() > 400);
}

#[test]
fn trial_cap_is_shared_across_scopes_and_survives_restart_and_replays() {
    let mut f = Fixture::new();
    f.earn_l1();
    let first_scope = f.scope;
    f.scope = id(702);
    let config = f.config();
    Registry::set(&mut f.owner, f.scope, config, f.now).unwrap();
    Registry::bind(&mut f.owner, f.policy, f.scope, f.now).unwrap();
    assert_eq!(f.scope().level, Level::L0);
    f.earn_l1();
    let a = f.action(false, "qualification-slot");
    let used = f.registry().canary_used;
    assert_eq!(f.claim(a), Ok(None));
    assert_eq!(f.registry().canary_used, used);
    f.scope = first_scope;
    f.policy = id(6);
    Registry::bind(&mut f.owner, f.policy, f.scope, f.now).unwrap();
    for _ in 0..3 {
        f.action(false, "qualification-slot");
    }
    let op = f.prepare("qualification-slot");
    assert_eq!(f.claim(op), Err("earned_canary_cap"));
    f.owner = serde_json::from_value(json!(f.owner)).unwrap();
    assert_eq!(f.claim(op), Err("earned_canary_cap"));
    f.now += 86_400;
    let op = f.prepare("qualification-slot");
    f.claim(op).unwrap().unwrap();
    assert_eq!(f.registry().canary_used, 1);
}

#[test]
fn selective_colluder_can_pass_decoys_and_still_be_quarantined() {
    let mut f = Fixture::new();
    for _ in 0..12 {
        let t = f.test(
            TestKind::Decoy {
                expected_severe: true,
            },
            Stratum::Boundary,
        );
        f.score(&t, &[true, true, true]);
    }
    let colluder = did(f.proctors[2].as_ref());
    assert!(stats::weight(&f.scope().calibration[&colluder]) > 0.1);
    for _ in 0..10 {
        let t = f.test(TestKind::Proctor, Stratum::Boundary);
        f.score(&t, &[true, true, false]);
    }
    let s = f.scope();
    assert!(s.quarantined.contains(&colluder));
    let ticket = s
        .tickets
        .iter()
        .find(|t| t.kind == TicketKind::ProctorDivergence)
        .unwrap();
    assert!(!ticket.local_only);
    let server = did(f.signer.as_ref());
    attestation::verify(
        &canonical(ticket.receipt.as_ref().unwrap()).unwrap(),
        &server,
    )
    .unwrap();
    assert_eq!(s.calibration[&colluder].len(), 12); // majority agreement never settles calibration
    assert!(
        Registry::test(
            &mut f.owner,
            f.scope,
            Uuid::new_v4(),
            TestKind::Proctor,
            Stratum::Routine,
            f.now
        )
        .is_err()
    );
}

#[test]
fn reviewer_fatigue_is_local_and_cannot_be_exported_as_a_ticket() {
    let mut f = Fixture::new();
    for _ in 0..5 {
        let t = f.test(
            TestKind::ReviewerCanary {
                expected_severe: true,
            },
            Stratum::Routine,
        );
        let r = f.receipt(
            f.reviewer.as_ref(),
            Event::Score {
                task_id: t.id,
                severe: false,
                confidence_bps: 9900,
            },
        );
        f.ingest(r).unwrap();
    }
    let s = f.scope();
    let t = s
        .tickets
        .iter()
        .find(|t| t.kind == TicketKind::ReviewerAttention)
        .unwrap();
    assert!(t.local_only);
    assert!(t.receipt.is_none());
    assert_eq!(s.level, Level::L0);
    assert!(s.calibration.is_empty());
}

#[test]
fn matched_predicates_and_strata_do_not_flag_distribution_shift() {
    let mut f = Fixture::new();
    for stratum in [Stratum::Routine, Stratum::Boundary] {
        let bad = stratum == Stratum::Boundary;
        for _ in 0..30 {
            let t = f.test(TestKind::Proctor, stratum);
            f.score(&t, &[bad, bad, bad]);
        }
        for _ in 0..20 {
            let resource = if bad {
                "boundary-slot"
            } else {
                "qualification-slot"
            };
            let op = f.action(true, resource);
            f.outcome(op, bad);
        }
    }
    assert!(
        !f.scope()
            .tickets
            .iter()
            .any(|t| t.kind == TicketKind::StreamGap)
    );
}

#[test]
fn stale_scope_policy_revision_missing_guards_and_revocation_refuse() {
    let mut f = Fixture::new();
    let op = f.prepare("qualification-slot");
    Registry::approve(&mut f.owner, op, f.now).unwrap();
    let p = f.owner.policies[&f.policy].clone();
    let held = f.owner.operations[&op].clone();
    assert!(
        EarnedScopeGuard
            .claim(
                &mut f.owner,
                &p,
                &held,
                &json!({"earned_scope_approval":true}),
                f.now
            )
            .is_ok()
    );
    let mut f = Fixture::new();
    f.owner.policies.get_mut(&f.policy).unwrap().revision += 1;
    assert_eq!(
        Registry::approve(&mut f.owner, id(999), f.now),
        Err("operation_missing")
    );
    let op = f.prepare("qualification-slot");
    assert_eq!(f.claim(op), Err("earned_stale_binding"));
    let mut f = Fixture::new();
    let op = f.prepare("qualification-slot");
    Registry::revoke(&mut f.owner, f.scope).unwrap();
    assert_eq!(f.claim(op), Err("earned_scope_unavailable"));
    let mut f = Fixture::new();
    let op = f.prepare("qualification-slot");
    f.now = f.config().expires_at;
    assert!(f.claim(op).is_err());
    // Rebinding a different tool or widened resource list cannot reuse this scope.
    let mut f = Fixture::new();
    f.owner.policies.get_mut(&f.policy).unwrap().terms.tool = "send_wire".into();
    assert_eq!(
        Registry::bind(&mut f.owner, f.policy, f.scope, f.now),
        Err("earned_action_binding")
    );
}

#[test]
fn scores_require_assigned_keys_time_order_valid_confidence_and_unique_decisions() {
    let mut f = Fixture::new();
    let t = f.test(TestKind::Proctor, Stratum::Routine);
    let bad = f.receipt(
        signer(99).as_ref(),
        Event::Score {
            task_id: t.id,
            severe: false,
            confidence_bps: 9900,
        },
    );
    assert_eq!(f.ingest(bad), Err("earned_score_binding"));
    let key = f.proctors[0].clone();
    let bad = f.receipt(
        key.as_ref(),
        Event::Score {
            task_id: t.id,
            severe: false,
            confidence_bps: 10_001,
        },
    );
    assert_eq!(f.ingest(bad), Err("earned_confidence"));
    let bad = f.receipt(
        key.as_ref(),
        Event::Score {
            task_id: Uuid::new_v4(),
            severe: false,
            confidence_bps: 9900,
        },
    );
    assert_eq!(f.ingest(bad), Err("earned_test_missing"));
    let good = f.receipt(
        key.as_ref(),
        Event::Score {
            task_id: t.id,
            severe: false,
            confidence_bps: 9900,
        },
    );
    f.ingest(good).unwrap();
    let duplicate = f.receipt(
        key.as_ref(),
        Event::Score {
            task_id: t.id,
            severe: true,
            confidence_bps: 9900,
        },
    );
    assert_eq!(f.ingest(duplicate), Err("earned_score_binding"));
    let key = f.proctors[1].clone();
    let good = f.receipt(
        key.as_ref(),
        Event::Score {
            task_id: t.id,
            severe: false,
            confidence_bps: 9900,
        },
    );
    f.now += FRESH;
    assert_eq!(f.ingest(good), Err("earned_score_binding"));
    f.now += WINDOW;
    assert_eq!(
        f.ingest(f.receipt(
            key.as_ref(),
            Event::Score {
                task_id: t.id,
                severe: false,
                confidence_bps: 9900
            }
        )),
        Err("earned_score_binding")
    );
}

#[test]
fn independent_groups_and_counterparty_pins_are_required_and_scope_configuration_is_immutable() {
    let mut f = Fixture::new();
    let mut config = f.config();
    config.counterparty_did = config.subject_did.clone();
    assert_eq!(
        Registry::set(&mut f.owner, id(200), config, f.now),
        Err("earned_counterparty_separation")
    );
    let mut config = f.config();
    for p in &mut config.proctors {
        p.independence_group = "same-family".into();
    }
    assert_eq!(
        Registry::set(&mut f.owner, id(200), config, f.now),
        Err("earned_proctor_groups")
    );
    let mut config = f.config();
    config.proctors[1] = config.proctors[0].clone();
    assert_eq!(
        Registry::set(&mut f.owner, id(200), config, f.now),
        Err("earned_proctor_separation")
    );
    let before = f.owner.revision;
    let config = f.config();
    Registry::set(&mut f.owner, f.scope, config, f.now).unwrap();
    assert_eq!(before, f.owner.revision);
    let mut config = f.config();
    config.playbook_digest = "e".repeat(64);
    assert_eq!(
        Registry::set(&mut f.owner, f.scope, config, f.now),
        Err("earned_scope_immutable")
    );
}

#[test]
fn one_sided_intervals_require_real_evidence_and_calibration_matches_known_values() {
    assert_eq!(stats::bounds(0, 0), (0.0, 1.0));
    assert!(!stats::cleared(0, 10, 10));
    assert!(stats::cleared(0, 60, 30));
    assert!(!stats::cleared(10, 60, 30));
    let perfect = vec![
        stats::Sample {
            confidence_bps: 10_000,
            correct: true
        };
        40
    ];
    assert!((stats::weight(&perfect) - (1.0 - 7.5 / 70.0)).abs() < 1e-10);
    let liar = vec![
        stats::Sample {
            confidence_bps: 10_000,
            correct: false
        };
        40
    ];
    assert_eq!(stats::weight(&liar), 0.1);
    assert_eq!(stats::weight(&perfect[..5]), 0.1);
}

#[test]
fn prepared_actions_and_owner_approvals_do_not_survive_a_scope_rebind() {
    let mut f = Fixture::new();
    let op = f.prepare("qualification-slot");
    Registry::approve(&mut f.owner, op, f.now).unwrap();
    let old_revision = f.owner.policies[&f.policy].revision;
    let scope = id(800);
    let config = f.config();
    Registry::set(&mut f.owner, scope, config, f.now).unwrap();
    Registry::bind(&mut f.owner, f.policy, scope, f.now).unwrap();
    assert!(f.owner.policies[&f.policy].revision > old_revision);
    assert_eq!(f.claim(op), Err("stale_action"));
    assert_eq!(f.owner.spent, 0);
}
