use nanda_locp::{Context, Policy, Trust, day, replay, sha, verify};
use serde_json::{Value, json};
use std::collections::BTreeMap;
fn data() -> Value {
    serde_json::from_str(include_str!("reference/locp-reference.json")).unwrap()
}
fn trust(d: &Value) -> Trust {
    Trust {
        authorities: BTreeMap::from([(
            "authority".into(),
            d["pins"]["authority"].as_str().unwrap().into(),
        )]),
        attesters: BTreeMap::from([
            (
                "observer".into(),
                d["pins"]["observer"].as_str().unwrap().into(),
            ),
            (
                "reviewer".into(),
                d["pins"]["reviewer"].as_str().unwrap().into(),
            ),
        ]),
        required_attesters: ["action.digest", "action.quantity", "action.resource"]
            .into_iter()
            .map(|s| (s.into(), vec!["observer".into()]))
            .collect(),
        optional_attesters: BTreeMap::from([("review.approved".into(), vec!["reviewer".into()])]),
    }
}
fn context() -> Context<'static> {
    Context {
        subject: "fixture-subject",
        audience: "fixture-audience",
        nonce: "0123456789abcdef0123456789abcdef",
        now: chrono::DateTime::parse_from_rfc3339("2026-12-17T21:00:00Z")
            .unwrap()
            .timestamp(),
        max_fact_age: 60,
    }
}
#[test]
fn original_python_outcome_trace_policy_fact_and_reference_parity() {
    let d = data();
    for case in d["cases"].as_array().unwrap() {
        let (facts, reference) = verify(
            &case["document"],
            &case["policy"],
            &case["disclosures"],
            &trust(&d),
            &context(),
        )
        .unwrap();
        assert_eq!(reference, case["evidence_ref"], "{}", case["id"]);
        let policy = Policy::load(&case["policy"], day("2026-12-17").unwrap()).unwrap();
        let (outcome, trace) = replay(&policy, &facts).unwrap();
        assert_eq!(outcome, case["document"]["outcome"]);
        assert_eq!(trace, case["trace_rows"]);
        assert_eq!(sha(&case["document"]).unwrap(), case["document_digest"]);
    }
}
#[test]
fn refuses_relabeling_policy_change_wrong_signer_review_and_leaf_substitution() {
    let d = data();
    let c = &d["cases"][0];
    for (path, value) in [
        ("/audience", json!("other")),
        ("/nonce", json!("another-nonce-00000000")),
        ("/subject", json!("another-agent")),
        ("/outcome", json!("NON_COMPLIANT")),
        ("/trace", json!(format!("sha256:{}", "0".repeat(64)))),
        ("/extra", json!(true)),
    ] {
        let mut document = c["document"].clone();
        if path == "/extra" {
            document["extra"] = value;
        } else {
            *document.pointer_mut(path).unwrap() = value;
        }
        assert!(
            verify(
                &document,
                &c["policy"],
                &c["disclosures"],
                &trust(&d),
                &context()
            )
            .is_err(),
            "{path}"
        );
    }
    let mut policy = c["policy"].clone();
    policy["conditions"][1]["value"] = json!(20);
    assert!(
        verify(
            &c["document"],
            &policy,
            &c["disclosures"],
            &trust(&d),
            &context()
        )
        .is_err()
    );
    let mut disclosures = c["disclosures"].clone();
    disclosures[0]["attestation"]["value"] = json!("another-resource");
    assert!(
        verify(
            &c["document"],
            &c["policy"],
            &disclosures,
            &trust(&d),
            &context()
        )
        .is_err()
    );
    let mut t = trust(&d);
    t.optional_attesters
        .insert("review.approved".into(), vec!["observer".into()]);
    assert!(
        verify(
            &c["document"],
            &c["policy"],
            &c["disclosures"],
            &t,
            &context()
        )
        .is_err()
    );
    let mut ctx = context();
    ctx.now += 61;
    assert!(
        verify(
            &c["document"],
            &c["policy"],
            &c["disclosures"],
            &trust(&d),
            &ctx
        )
        .is_err()
    );
    ctx.now -= 62;
    assert!(
        verify(
            &c["document"],
            &c["policy"],
            &c["disclosures"],
            &trust(&d),
            &ctx
        )
        .is_err()
    );
}
#[test]
fn unsupported_grammar_and_nonactive_days_refuse_and_provenance_matches() {
    let d = data();
    let c = &d["cases"][0];
    for (key, value) in [
        ("computed", json!("custom")),
        (
            "when",
            json!({"field":"review.approved","operator":"==","value":true}),
        ),
        ("operator", json!("matches")),
    ] {
        let mut policy = c["policy"].clone();
        policy["conditions"][0][key] = value;
        assert!(Policy::load(&policy, day("2026-12-17").unwrap()).is_err());
    }
    let mut policy = c["policy"].clone();
    policy["status"] = json!("PROPOSED");
    assert!(Policy::load(&policy, day("2026-12-17").unwrap()).is_err());
    assert!(Policy::load(&c["policy"], day("2025-12-31").unwrap()).is_err());
    assert!(day("2026-2-3").is_err());
    let p: Value = serde_json::from_str(include_str!("reference/PROVENANCE.json")).unwrap();
    assert_eq!(
        nanda_action_gate::digest(include_bytes!("reference/locp-reference.json")),
        p["reference_sha256"]
    );
}

#[test]
fn original_aae_reserved_locp_reference_bytes_are_preserved() {
    use nanda_action_gate::evidence::{self, Statement};
    let d = data();
    let signer = sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[3; 32]).unwrap();
    for case in d["cases"].as_array().unwrap() {
        let e = &case["original_aae"];
        let actual = evidence::issue(
            signer.as_ref(),
            Statement {
                actor: e["agent_id"].as_str().unwrap(),
                operation: e["action"]["resource"].as_str().unwrap(),
                params: e["action"]["params"].clone(),
                policy: e["policy_id"].as_str().unwrap(),
                outcome: e["outcome"].as_str().unwrap(),
                previous: None,
                at: context().now,
            },
        )
        .unwrap();
        assert_eq!(&actual, e);
        assert_eq!(
            e["action"]["params"]["stellarminds.ai.evidence"],
            case["evidence_ref"]
        );
    }
}
