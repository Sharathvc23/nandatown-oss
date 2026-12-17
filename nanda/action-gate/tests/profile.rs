use nanda_action_gate::{
    Call, evidence, occurrence,
    provider::{self, FenceContext, Profile},
    state::{Owner, Request, Terms},
};
use serde_json::{Value, json};
use sm_signing::{SigAlg, load_signer};
use std::sync::Arc;
use uuid::Uuid;

fn reference() -> Value {
    serde_json::from_str(include_str!("reference/action-reference.json")).unwrap()
}
fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x00000000000040008000000000000000 + n)
}
fn setup() -> (Owner, Terms, Arc<dyn sm_signing::Signer>) {
    let data = reference();
    let signer: Arc<dyn sm_signing::Signer> =
        Arc::from(load_signer(SigAlg::Ed25519, &[3; 32]).unwrap());
    let mut owner = Owner::new(
        id(1),
        id(2),
        signer.as_ref(),
        2,
        1_900_000_000,
        1_800_000_000,
    )
    .unwrap();
    let terms = Terms {
        policy_id: id(6),
        job_id: id(3),
        agent_id: id(4),
        connector_id: id(5),
        flow_id: "f".repeat(32),
        tool: "reserve".into(),
        resources: vec!["qualification-slot".into()],
        max_actions: 2,
        expires_at: 1_900_000_000,
        executor_epoch: 1,
        required_checks: vec![],
        revoked: false,
    };
    owner
        .put_policy(
            terms.clone(),
            serde_json::from_value(data["profile"].clone()).unwrap(),
            1_800_000_000,
        )
        .unwrap();
    let r = &data["fences"][0];
    owner
        .adopt(
            id(6),
            r["receipt"].clone(),
            r["signature"].as_str().unwrap().into(),
        )
        .unwrap();
    (owner, terms, signer)
}
fn call() -> Call {
    Call {
        owner: id(1),
        generic_transport: true,
        http: None,
        agent: id(4),
        connector: id(5),
        endpoint: "https://provider.fixture.invalid/mcp".into(),
        flow: Some("f".repeat(32)),
        tool: "reserve".into(),
        arguments: json!({"resource":"qualification-slot","quantity":1}),
    }
}

#[test]
fn original_python_aae_signatures_ascii_json_and_occurrences_match() {
    let data = reference();
    let signer = load_signer(SigAlg::Ed25519, &[3; 32]).unwrap();
    assert_eq!(
        occurrence(
            data["owner"].as_str().unwrap(),
            data["tenant"].as_str().unwrap(),
            data["job"].as_str().unwrap(),
            data["operation"].as_str().unwrap()
        )
        .unwrap(),
        data["occurrence"]
    );
    for c in data["aae"].as_array().unwrap() {
        let e = &c["envelope"];
        let own = evidence::issue(
            signer.as_ref(),
            evidence::Statement {
                actor: e["agent_id"].as_str().unwrap(),
                operation: e["action"]["resource"].as_str().unwrap(),
                params: e["action"]["params"].clone(),
                policy: e["policy_id"].as_str().unwrap(),
                outcome: "authorized",
                previous: None,
                at: chrono::DateTime::parse_from_rfc3339(e["issued_at"].as_str().unwrap())
                    .unwrap()
                    .timestamp(),
            },
        )
        .unwrap();
        assert_eq!(&own, e);
        assert_eq!(
            evidence::verify(
                e,
                &signer.public_key_bytes(),
                e["agent_id"].as_str().unwrap(),
                None
            )
            .unwrap(),
            c["hash"]
        );
        let mut changed = e.clone();
        changed["action"]["params"]["quantity"] = json!(42);
        assert!(
            evidence::verify(
                &changed,
                &signer.public_key_bytes(),
                e["agent_id"].as_str().unwrap(),
                None
            )
            .is_err()
        );
    }
    assert!(evidence::ascii_json(&json!({"v":1.5})).is_err());
    assert!(nanda_action_gate::parse(b"{\"a\":1,\"a\":2}").is_err());
}

#[test]
fn actual_python_detached_provider_signatures_and_fence_negatives() {
    let d = reference();
    let profile: Profile = serde_json::from_value(d["profile"].clone()).unwrap();
    let ctx = FenceContext {
        owner: d["owner"].as_str().unwrap(),
        tenant: d["tenant"].as_str().unwrap(),
        job: d["job"].as_str().unwrap(),
        epoch: 1,
        generation: 1,
        retired_epoch: 0,
        previous_sequence: 0,
        previous_digest: None,
    };
    for c in d["fences"].as_array().unwrap() {
        assert_eq!(
            provider::fence(
                &c["receipt"],
                c["signature"].as_str().unwrap(),
                &profile,
                &ctx
            )
            .is_ok(),
            c["accepted"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
    }
    let mut wrong = profile.key.clone();
    wrong.kid = "not-pinned".into();
    assert!(wrong.point().is_err());
}

#[test]
fn committed_claim_replay_keeps_exposure_and_never_issues_a_second_send() {
    let (mut state, _, signer) = setup();
    state
        .prepare(
            id(7),
            id(6),
            Request {
                resource: "qualification-slot".into(),
                quantity: 1,
            },
            1_850_000_000,
            1_800_000_000,
        )
        .unwrap();
    let first = state
        .claim(
            signer.as_ref(),
            &call(),
            id(7),
            &json!({}),
            &[],
            1_800_000_001,
        )
        .unwrap()
        .unwrap();
    assert_eq!(first["occurrence_key"], reference()["occurrence"]);
    assert_eq!(state.spent, 1);
    assert_eq!(state.operations[&id(7)].state, "unknown");
    let snapshot = serde_json::to_value(&state).unwrap();
    state = serde_json::from_value(snapshot.clone()).unwrap();
    assert!(
        state
            .claim(
                signer.as_ref(),
                &call(),
                id(7),
                &json!({}),
                &[],
                1_800_000_002
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(serde_json::to_value(&state).unwrap(), snapshot);
    state
        .retain(id(7), Some(json!({"result":{"ok":true}})))
        .unwrap();
    assert_eq!(state.operations[&id(7)].state, "unknown");
    assert_eq!(state.spent, 1);
}

#[test]
fn changed_arguments_context_policy_revocation_and_missing_guards_refuse() {
    let (mut state, terms, signer) = setup();
    state
        .prepare(
            id(7),
            id(6),
            Request {
                resource: "qualification-slot".into(),
                quantity: 1,
            },
            1_850_000_000,
            1_800_000_000,
        )
        .unwrap();
    let mut bads = vec![];
    let mut c = call();
    c.agent = id(20);
    bads.push(c);
    let mut c = call();
    c.flow = None;
    bads.push(c);
    let mut c = call();
    c.connector = id(20);
    bads.push(c);
    let mut c = call();
    c.arguments["quantity"] = json!(2);
    bads.push(c);
    for c in bads {
        assert!(
            state
                .clone()
                .claim(signer.as_ref(), &c, id(7), &json!({}), &[], 1_800_000_001)
                .is_err()
        );
    }
    let profile = state.policies[&id(6)].profile.clone();
    let mut t = terms;
    t.revoked = true;
    state
        .put_policy(t.clone(), profile.clone(), 1_800_000_001)
        .unwrap();
    assert!(
        state
            .claim(
                signer.as_ref(),
                &call(),
                id(7),
                &json!({}),
                &[],
                1_800_000_002
            )
            .is_err()
    );
    t.revoked = false;
    t.required_checks = vec!["locp".into()];
    state.put_policy(t, profile, 1_800_000_003).unwrap();
    state
        .prepare(
            id(8),
            id(6),
            Request {
                resource: "qualification-slot".into(),
                quantity: 1,
            },
            1_850_000_000,
            1_800_000_004,
        )
        .unwrap();
    assert_eq!(
        state
            .claim(
                signer.as_ref(),
                &call(),
                id(8),
                &json!({}),
                &[],
                1_800_000_005
            )
            .unwrap_err(),
        "required_guard_unavailable"
    );
    assert_eq!(state.spent, 0);
}

#[test]
fn shared_usage_survives_policy_updates_and_recovery_holds_need_fences() {
    let (mut state, mut terms, signer) = setup();
    for op in [id(7), id(8)] {
        state
            .prepare(
                op,
                id(6),
                Request {
                    resource: "qualification-slot".into(),
                    quantity: 1,
                },
                1_850_000_000,
                1_800_000_000,
            )
            .unwrap();
        state
            .claim(signer.as_ref(), &call(), op, &json!({}), &[], 1_800_000_001)
            .unwrap()
            .unwrap();
    }
    let profile = state.policies[&id(6)].profile.clone();
    terms.expires_at -= 1;
    state.put_policy(terms, profile, 1_800_000_002).unwrap();
    state
        .prepare(
            id(9),
            id(6),
            Request {
                resource: "qualification-slot".into(),
                quantity: 1,
            },
            1_850_000_000,
            1_800_000_003,
        )
        .unwrap();
    assert_eq!(
        state
            .claim(
                signer.as_ref(),
                &call(),
                id(9),
                &json!({}),
                &[],
                1_800_000_004
            )
            .unwrap_err(),
        "action_budget_exhausted"
    );
    state.begin_recovery().unwrap();
    assert!(state.finish_recovery().is_err());
    assert_eq!(state.spent, 2);
    assert!(state.recovery_hold);
    assert!(
        state
            .check(
                id(1),
                id(2),
                load_signer(SigAlg::Ed25519, &[4; 32]).unwrap().as_ref()
            )
            .is_err()
    );
}

#[test]
fn evidence_chain_requires_external_head_count_and_key() {
    let (mut state, _, signer) = setup();
    for op in [id(7), id(8)] {
        state
            .decision(
                signer.as_ref(),
                op,
                id(6),
                "denied",
                json!({"reason":"fixture"}),
                1_800_000_000,
            )
            .unwrap();
    }
    let key = signer.public_key_bytes();
    evidence::verify_chain(
        &state.decisions,
        &key,
        &id(1).to_string(),
        2,
        state.head.as_deref(),
    )
    .unwrap();
    assert!(
        evidence::verify_chain(
            &state.decisions[..1],
            &key,
            &id(1).to_string(),
            2,
            state.head.as_deref()
        )
        .is_err()
    );
    let mut reordered = state.decisions.clone();
    reordered.reverse();
    assert!(
        evidence::verify_chain(
            &reordered,
            &key,
            &id(1).to_string(),
            2,
            state.head.as_deref()
        )
        .is_err()
    );
    assert!(
        evidence::verify_chain(
            &state.decisions,
            &[4; 32],
            &id(1).to_string(),
            2,
            state.head.as_deref()
        )
        .is_err()
    );
    let mut changed = state.decisions.clone();
    changed[0]["extra"] = json!(true);
    assert!(
        evidence::verify_chain(&changed, &key, &id(1).to_string(), 2, state.head.as_deref())
            .is_err()
    );
    assert!(evidence::verify_chain(&state.decisions, &key, &id(1).to_string(), 2, None).is_err());
    evidence::verify_chain(&[], &key, &id(1).to_string(), 0, None).unwrap();
}

#[test]
fn preparation_limits_idempotency_policy_identity_and_expiry() {
    let (mut state, mut terms, signer) = setup();
    let profile = state.policies[&id(6)].profile.clone();
    let request = Request {
        resource: "qualification-slot".into(),
        quantity: 1,
    };
    assert!(
        state
            .prepare(id(7), id(6), request.clone(), 1_850_000_000, 1_800_000_000)
            .unwrap()
    );
    let rev = state.revision;
    assert!(
        !state
            .prepare(id(7), id(6), request.clone(), 1_850_000_000, 1_800_000_000)
            .unwrap()
    );
    assert_eq!(state.revision, rev);
    assert!(
        state
            .prepare(id(7), id(6), request.clone(), 1_840_000_000, 1_800_000_000)
            .is_err()
    );
    assert!(
        state
            .prepare(
                id(8),
                id(6),
                Request {
                    quantity: 2,
                    ..request.clone()
                },
                1_850_000_000,
                1_800_000_000
            )
            .is_err()
    );
    assert!(
        state
            .prepare(
                id(8),
                id(6),
                Request {
                    resource: "other".into(),
                    ..request.clone()
                },
                1_850_000_000,
                1_800_000_000
            )
            .is_err()
    );
    assert!(
        state
            .clone()
            .claim(
                signer.as_ref(),
                &call(),
                id(7),
                &json!({}),
                &[],
                1_850_000_000
            )
            .is_err()
    );
    let mut endpoint = call();
    endpoint.endpoint = "https://another.invalid/mcp".into();
    assert!(
        state
            .clone()
            .claim(
                signer.as_ref(),
                &endpoint,
                id(7),
                &json!({}),
                &[],
                1_800_000_001
            )
            .is_err()
    );
    let mut changed = terms.clone();
    changed.agent_id = id(99);
    assert!(
        state
            .clone()
            .put_policy(changed, profile.clone(), 1_800_000_001)
            .is_err()
    );
    let mut changed = terms.clone();
    changed.executor_epoch = 3;
    assert!(
        state
            .clone()
            .put_policy(changed, profile.clone(), 1_800_000_001)
            .is_err()
    );
    let mut changed = terms.clone();
    changed.job_id = id(99);
    assert!(
        state
            .clone()
            .put_policy(changed, profile.clone(), 1_800_000_001)
            .is_err()
    );
    let mut duplicate = terms.clone();
    duplicate.policy_id = id(9);
    assert!(
        state
            .clone()
            .put_policy(duplicate, profile.clone(), 1_800_000_001)
            .is_err()
    );
    terms.executor_epoch = 2;
    state.put_policy(terms, profile, 1_800_000_001).unwrap();
    assert!(!state.policies[&id(6)].active);
    assert!(
        state
            .prepare(id(8), id(6), request, 1_850_000_000, 1_800_000_002)
            .is_err()
    );
}

#[test]
fn bounded_inputs_and_ascii_profile_refuse_unsupported_numbers() {
    assert!(nanda_action_gate::parse(b"").is_err());
    assert!(nanda_action_gate::parse(&vec![b' '; nanda_action_gate::MAX_BYTES + 1]).is_err());
    assert!(
        nanda_action_gate::parse(format!("{}0{}", "[".repeat(25), "]".repeat(25)).as_bytes())
            .is_err()
    );
    assert!(
        nanda_action_gate::parse(serde_json::to_string(&vec![0; 20_001]).unwrap().as_bytes())
            .is_err()
    );
    for v in [
        json!(1.0),
        json!(nanda_action_gate::MAX_INTEGER + 1),
        json!(-(nanda_action_gate::MAX_INTEGER as i64) - 1),
    ] {
        assert!(evidence::ascii_json(&v).is_err());
    }
    let mut deep = json!(0);
    for _ in 0..25 {
        deep = json!([deep]);
    }
    assert!(evidence::ascii_json(&deep).is_err());
    assert!(evidence::ascii_json(&json!("x".repeat(nanda_action_gate::MAX_BYTES))).is_err());
    let signer = load_signer(SigAlg::Ed25519, &[3; 32]).unwrap();
    assert!(
        Owner::new(
            id(1),
            id(2),
            signer.as_ref(),
            0,
            1_900_000_000,
            1_800_000_000
        )
        .is_err()
    );
    let (mut state, _, _) = setup();
    state.revision = nanda_action_gate::MAX_INTEGER;
    assert!(state.bump().is_err());
    assert!(occurrence("", "t", "j", "o").is_err());
}

#[test]
fn offline_cli_verifies_external_chain_and_refuses_truncation() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let (mut state, _, signer) = setup();
    state
        .decision(
            signer.as_ref(),
            id(7),
            id(6),
            "denied",
            json!({"reason":"fixture"}),
            1_800_000_000,
        )
        .unwrap();
    let check = |payload: &[u8], head: &str, count: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nanda-action-verify"))
            .args([
                id(1).to_string(),
                hex::encode(signer.public_key_bytes()),
                head.into(),
                count.into(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(payload).unwrap();
        child.wait_with_output().unwrap()
    };
    let encoded = serde_json::to_vec(&state.decisions).unwrap();
    let head = state.head.as_deref().unwrap();
    let accepted = check(&encoded, head, "1");
    assert!(accepted.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&accepted.stdout).unwrap()["current_authority"],
        "unknown"
    );
    assert!(!check(b"[]", head, "1").status.success());
    assert!(!check(&encoded, &"0".repeat(64), "1").status.success());
    assert!(!check(b"[", head, "1").status.success());
}

#[test]
fn signing_failure_cannot_produce_a_claim_or_spend() {
    struct Broken(Vec<u8>);
    impl sm_signing::Signer for Broken {
        fn alg(&self) -> SigAlg {
            SigAlg::Ed25519
        }
        fn public_key_bytes(&self) -> Vec<u8> {
            self.0.clone()
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, sm_signing::Error> {
            Ok(vec![0; 64])
        }
    }
    let (mut state, _, signer) = setup();
    state
        .prepare(
            id(7),
            id(6),
            Request {
                resource: "qualification-slot".into(),
                quantity: 1,
            },
            1_850_000_000,
            1_800_000_000,
        )
        .unwrap();
    let before = serde_json::to_value(&state).unwrap();
    assert_eq!(
        state
            .claim(
                &Broken(signer.public_key_bytes()),
                &call(),
                id(7),
                &json!({}),
                &[],
                1_800_000_001
            )
            .unwrap_err(),
        "evidence_signature"
    );
    assert_eq!(serde_json::to_value(&state).unwrap(), before);
}

#[test]
fn recorded_reference_bytes_match_provenance() {
    let provenance: Value =
        serde_json::from_str(include_str!("reference/PROVENANCE.json")).unwrap();
    assert_eq!(
        nanda_action_gate::digest(include_bytes!("reference/action-reference.json")),
        provenance["reference_sha256"]
    );
}

#[test]
fn replacement_can_bind_a_new_native_flow_only_in_a_new_fenced_epoch() {
    let (state, mut terms, _) = setup();
    let profile = state.policies[&id(6)].profile.clone();
    terms.flow_id = "replacement-flow".into();
    assert!(
        state
            .clone()
            .put_policy(terms.clone(), profile.clone(), 1_800_000_001)
            .is_err()
    );
    terms.executor_epoch = 2;
    let mut changed = state;
    changed.put_policy(terms, profile, 1_800_000_001).unwrap();
    assert!(!changed.policies[&id(6)].active);
    assert_eq!(changed.policies[&id(6)].retired_epoch, 1);
    assert_eq!(changed.policies[&id(6)].terms.flow_id, "replacement-flow");
    assert_eq!(changed.spent, 0);
}
