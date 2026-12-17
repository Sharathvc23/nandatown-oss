use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use nanda_task_evidence::{
    Pins, assess,
    producer::{self, DecisionInput},
};
use serde_json::Value;
use sm_signing::{SigAlg, Signer, load_signer};
use uuid::Uuid;

fn signers() -> (Box<dyn Signer>, Box<dyn Signer>) {
    (
        load_signer(SigAlg::Ed25519, &[1; 32]).unwrap(),
        load_signer(SigAlg::Ed25519, &[2; 32]).unwrap(),
    )
}

#[test]
fn native_writers_reproduce_every_record_and_signature_in_the_python_workflow() {
    let data: Value = serde_json::from_str(include_str!("reference/task-profile.json")).unwrap();
    let row = &data["cases"][0];
    let old: Value =
        serde_json::from_slice(&STANDARD.decode(row["bundle"].as_str().unwrap()).unwrap()).unwrap();
    let request = producer::sum_request("native-task", "native-context", &[12, -2, 31]).unwrap();
    assert_eq!(
        request,
        STANDARD.decode(row["request"].as_str().unwrap()).unwrap()
    );
    let result = STANDARD.decode(row["result"].as_str().unwrap()).unwrap();
    let (owner, provider) = signers();
    let id = |v: &Value| Uuid::parse_str(v["receipt_id"].as_str().unwrap()).unwrap();
    let at = "2026-12-16T00:00:00Z";
    let proposal = producer::propose(
        owner.as_ref(),
        row["pins"]["provider_did"].as_str().unwrap(),
        &request,
        at,
        "2027-01-01T00:00:00Z",
        id(&old["grants"][0]),
        id(&old["agreement"]),
    )
    .unwrap();
    let confirmed = producer::confirm(provider.as_ref(), &proposal, &request, &[]).unwrap();
    assert_eq!(
        producer::confirm(provider.as_ref(), &confirmed, &request, &[])
            .unwrap()
            .agreement,
        confirmed.agreement
    );
    let delivery = producer::deliver(
        provider.as_ref(),
        &confirmed,
        &request,
        &result,
        id(&old["deliveries"][0]),
        at,
    )
    .unwrap();
    let pins: Pins = serde_json::from_value(row["pins"].clone()).unwrap();
    assert_eq!(
        producer::receipt_link(&confirmed.agreement).unwrap(),
        pins.agreement
    );
    assert_eq!(producer::receipt_link(&delivery).unwrap(), pins.delivery);
    let decision = producer::decide(
        owner.as_ref(),
        &confirmed,
        &delivery,
        DecisionInput {
            request: &request,
            result: &result,
            pins: &pins,
            revocations: &[],
            receipt_id: id(&old["decisions"][0]),
            issued_at: at,
        },
    )
    .unwrap();
    let bundle = producer::bundle(&confirmed, &[delivery], &[decision]);
    assert_eq!(bundle, old);
    let report = assess(
        &serde_json::to_vec(&bundle).unwrap(),
        &request,
        &result,
        &pins,
        &BTreeMap::new(),
        &[],
        None,
    );
    assert!(report.accepted);
    assert!(!report.execution_authorized);
}

#[test]
fn recipient_writer_rejects_a_real_signed_wrong_result_and_wrong_roles() {
    let data: Value = serde_json::from_str(include_str!("reference/task-profile.json")).unwrap();
    let row = &data["cases"][0];
    let (owner, provider) = signers();
    let at = "2026-12-16T00:00:00Z";
    let request = producer::sum_request("native-task", "native-context", &[12, -2, 31]).unwrap();
    let proposal = producer::propose(
        owner.as_ref(),
        row["pins"]["provider_did"].as_str().unwrap(),
        &request,
        at,
        "2027-01-01T00:00:00Z",
        Uuid::new_v4(),
        Uuid::new_v4(),
    )
    .unwrap();
    assert!(producer::confirm(owner.as_ref(), &proposal, &request, &[]).is_err());
    let confirmed = producer::confirm(provider.as_ref(), &proposal, &request, &[]).unwrap();
    let wrong = b"{\"sum\":42}";
    assert!(
        producer::deliver(
            owner.as_ref(),
            &confirmed,
            &request,
            wrong,
            Uuid::new_v4(),
            at
        )
        .is_err()
    );
    let delivery = producer::deliver(
        provider.as_ref(),
        &confirmed,
        &request,
        wrong,
        Uuid::new_v4(),
        at,
    )
    .unwrap();
    let mut pins: Pins = serde_json::from_value(row["pins"].clone()).unwrap();
    pins.agreement = producer::receipt_link(&confirmed.agreement).unwrap();
    pins.delivery = producer::receipt_link(&delivery).unwrap();
    let decision = producer::decide(
        owner.as_ref(),
        &confirmed,
        &delivery,
        DecisionInput {
            request: &request,
            result: wrong,
            pins: &pins,
            revocations: &[],
            receipt_id: Uuid::new_v4(),
            issued_at: at,
        },
    )
    .unwrap();
    assert_eq!(
        decision["extensions"]["agencyreceipts.ai.task_acceptance"]["decision"],
        "rejected"
    );
    let bundle = producer::bundle(&confirmed, &[delivery], &[decision]);
    let report = assess(
        &serde_json::to_vec(&bundle).unwrap(),
        &request,
        wrong,
        &pins,
        &BTreeMap::new(),
        &[],
        None,
    );
    assert!(report.evidence_verified);
    assert!(!report.correct);
    assert!(!report.accepted);
    assert!(
        producer::propose(
            owner.as_ref(),
            row["pins"]["provider_did"].as_str().unwrap(),
            &request,
            at,
            "2026-12-15T00:00:00Z",
            Uuid::new_v4(),
            Uuid::new_v4()
        )
        .is_err()
    );
}
