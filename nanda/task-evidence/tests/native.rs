use base64::{Engine, engine::general_purpose::STANDARD};
use nanda_task_evidence::{
    PROFILE,
    bindings::OperatorBindings,
    native::{Capsule, held_task},
};
use serde_json::{Value, json};
use sm_signing::{SigAlg, load_signer};

const OWNER: &str = "00000000-0000-4000-8000-000000000001";
const PROVIDER: &str = "00000000-0000-4000-8000-000000000002";

fn fixture() -> (Value, Value, Value) {
    let data: Value = serde_json::from_str(include_str!("reference/task-profile.json")).unwrap();
    let row = data["cases"][0].clone();
    let pins = &row["pins"];
    let config = json!({"format":"nanda.task-evidence-bindings/1","revision":"fixture-1",
        "agents":[{"agent_id":OWNER,"purpose":PROFILE,"receipt_did":pins["requester_did"]},
                  {"agent_id":PROVIDER,"purpose":PROFILE,"receipt_did":pins["provider_did"]}],"revocations":[]});
    let body = json!({"id":pins["task_id"],"contextId":pins["context_id"],"status":{"state":"completed"},
        "unrelated_fraction":0.5,"metadata":{"unrelated":"preserved","nanda.task_input":{
            "format":PROFILE,"provider_agent_id":PROVIDER,"binding_revision":"fixture-1",
            "request_digest":pins["request_digest"],"agreement":pins["agreement"],"delivery":pins["delivery"]}}});
    (row, config, body)
}

fn load(config: &Value) -> OperatorBindings {
    OperatorBindings::from_operator_json(&serde_json::to_vec(config).unwrap()).unwrap()
}

#[test]
fn operator_bindings_and_native_task_fields_supply_the_held_context() {
    let (row, config, body) = fixture();
    let bindings = load(&config);
    let held = held_task(
        OWNER,
        "native-task",
        "native-context",
        &body.to_string(),
        &bindings,
    )
    .unwrap();
    assert_eq!(
        held.pins,
        serde_json::from_value(row["pins"].clone()).unwrap()
    );
    assert_eq!(held.provider_agent_id, PROVIDER);
    assert_eq!(held.binding_revision, "fixture-1");
    assert!(bindings.revocations().is_empty());
    let mut unrelated = body.clone();
    unrelated["unrelated_fraction"] = json!(1.5);
    assert_eq!(
        held_task(
            OWNER,
            "native-task",
            "native-context",
            &unrelated.to_string(),
            &bindings
        )
        .unwrap(),
        held
    );
}

#[test]
fn changed_identity_purpose_revision_and_duplicate_bindings_refuse() {
    let (_, config, _) = fixture();
    let mut invalids = Vec::new();
    let mut v = config.clone();
    v["agents"][0]["purpose"] = json!("another-purpose");
    invalids.push(v);
    let mut v = config.clone();
    v["agents"][0]["agent_id"] = json!("not-a-native-id");
    invalids.push(v);
    let mut v = config.clone();
    v["agents"][0]["receipt_did"] = json!("did:web:untrusted.invalid");
    invalids.push(v);
    let mut v = config.clone();
    v["revision"] = json!("");
    invalids.push(v);
    let mut v = config.clone();
    v["format"] = json!("other-profile");
    invalids.push(v);
    let mut v = config.clone();
    let first = v["agents"][0].clone();
    v["agents"].as_array_mut().unwrap().push(first);
    invalids.push(v);
    let mut v = config.clone();
    v["revocations"] = Value::Null;
    invalids.push(v);
    let mut v = config.clone();
    v["auto_enroll"] = json!(true);
    invalids.push(v);
    for v in invalids {
        assert!(OperatorBindings::from_operator_json(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    assert!(OperatorBindings::from_operator_json(b"{\"format\":\"a\",\"format\":\"b\"}").is_err());
}

#[test]
fn offered_metadata_cannot_replace_operator_keys_or_native_task_identity() {
    let (_, config, body) = fixture();
    let bindings = load(&config);
    assert!(
        held_task(
            PROVIDER,
            "native-task",
            "native-context",
            &body.to_string(),
            &bindings
        )
        .is_err()
    );
    assert!(
        held_task(
            OWNER,
            "another-task",
            "native-context",
            &body.to_string(),
            &bindings
        )
        .is_err()
    );
    assert!(
        held_task(
            OWNER,
            "native-task",
            "another-context",
            &body.to_string(),
            &bindings
        )
        .is_err()
    );
    let mut changed = body.clone();
    changed["metadata"]["nanda.task_input"]["binding_revision"] = json!("retired-revision");
    assert!(
        held_task(
            OWNER,
            "native-task",
            "native-context",
            &changed.to_string(),
            &bindings
        )
        .is_err()
    );
    let mut changed = body.clone();
    changed["metadata"]["nanda.task_input"]["receipt_did"] = json!("did:key:offered");
    assert!(
        held_task(
            OWNER,
            "native-task",
            "native-context",
            &changed.to_string(),
            &bindings
        )
        .is_err()
    );
    let duplicate = body
        .to_string()
        .replacen("\"id\":", "\"id\":\"substituted\",\"id\":", 1);
    assert!(
        held_task(
            OWNER,
            "native-task",
            "native-context",
            &duplicate,
            &bindings
        )
        .is_err()
    );
}

#[test]
fn retained_capsules_preserve_original_bytes_and_refuse_changed_context() {
    let (row, config, body) = fixture();
    let bindings = load(&config);
    let held = held_task(
        OWNER,
        "native-task",
        "native-context",
        &body.to_string(),
        &bindings,
    )
    .unwrap();
    let original: Vec<Vec<u8>> = ["bundle", "request", "result"]
        .iter()
        .map(|k| STANDARD.decode(row[*k].as_str().unwrap()).unwrap())
        .collect();
    let capsule = Capsule::new(&held, &original[0], &original[1], &original[2]).unwrap();
    assert!(capsule.matches(&held));
    assert_eq!(
        capsule.inputs().unwrap(),
        (
            original[0].clone(),
            original[1].clone(),
            original[2].clone()
        )
    );
    let decoded: Capsule = serde_json::from_slice(&serde_json::to_vec(&capsule).unwrap()).unwrap();
    assert_eq!(decoded, capsule);
    let mut changed = held.clone();
    changed.pins.context_id = "different".into();
    assert!(!capsule.matches(&changed));
    let mut corrupt = capsule;
    corrupt.bundle = "bad base64".into();
    assert!(corrupt.inputs().is_err());
    assert!(Capsule::new(&held, b"", b"request", b"result").is_err());
}

#[test]
fn operator_selected_cose_pin_is_used_with_the_exact_native_agent() {
    let (_, config, _) = fixture();
    let bindings = load(&config);
    let owner_signer = load_signer(SigAlg::Ed25519, &[1; 32]).unwrap();
    let provider_signer = load_signer(SigAlg::Ed25519, &[2; 32]).unwrap();
    let pin = bindings.cose_pin(OWNER).unwrap();
    let encoded = pin
        .export_cose(OWNER, b"original bytes", owner_signer.as_ref())
        .unwrap();
    assert_eq!(
        pin.verify_cose(OWNER, &encoded, None).unwrap().payload(),
        b"original bytes"
    );
    assert!(pin.verify_cose(PROVIDER, &encoded, None).is_err());
    assert!(
        pin.export_cose(OWNER, b"original bytes", provider_signer.as_ref())
            .is_err()
    );
    assert!(
        bindings
            .cose_pin("00000000-0000-4000-8000-000000000003")
            .is_err()
    );
}
