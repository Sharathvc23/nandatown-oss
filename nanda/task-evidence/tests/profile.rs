use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use nanda_task_evidence::{MAX_BYTES, Pins, assess, digest};
use serde_json::{Value, json};

fn corpus() -> Value {
    serde_json::from_str(include_str!("reference/task-profile.json")).unwrap()
}

fn bytes(row: &Value, key: &str) -> Vec<u8> {
    STANDARD.decode(row[key].as_str().unwrap()).unwrap()
}

#[test]
fn native_assessor_matches_all_recorded_python_profile_verdicts() {
    let data = corpus();
    let mut seen = 0;
    let mut mismatches = Vec::new();
    for row in data["cases"].as_array().unwrap() {
        let pins: Pins = serde_json::from_value(row["pins"].clone()).unwrap();
        let held: BTreeMap<String, Value> =
            serde_json::from_value(row["held_grants"].clone()).unwrap();
        let revocations: Vec<Value> = serde_json::from_value(row["revocations"].clone()).unwrap();
        let at = row["at"]
            .as_str()
            .map(|s| s.parse::<DateTime<Utc>>().unwrap());
        let report = assess(
            &bytes(row, "bundle"),
            &bytes(row, "request"),
            &bytes(row, "result"),
            &pins,
            &held,
            &revocations,
            at,
        );
        let actual = serde_json::to_value(report).unwrap();
        for key in [
            "evidence_verified",
            "correct",
            "accepted",
            "history_complete",
            "current_authority",
            "execution_authorized",
        ] {
            if actual[key] != row["expected"][key] {
                mismatches.push(format!(
                    "case {} field {key}: actual {}, expected {}, reason {}",
                    row["id"], actual[key], row["expected"][key], actual["reason"]
                ));
            }
        }
        seen += 1;
    }
    assert_eq!(seen, 41);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn recorded_bytes_match_their_pinned_provenance() {
    let provenance: Value =
        serde_json::from_str(include_str!("reference/PROVENANCE.json")).unwrap();
    assert_eq!(
        digest(include_bytes!("reference/task-profile.json")),
        format!(
            "sha256:{}",
            provenance["reference_sha256"].as_str().unwrap()
        )
    );
    assert_eq!(provenance["case_count"], 41);
    assert_eq!(provenance["revision"], corpus()["source_revision"]);
}

#[test]
fn malformed_duplicate_and_oversized_inputs_cannot_create_acceptance() {
    let data = corpus();
    let row = &data["cases"][0];
    let pins: Pins = serde_json::from_value(row["pins"].clone()).unwrap();
    let request = bytes(row, "request");
    let bundle = bytes(row, "bundle");
    let result = bytes(row, "result");
    for malformed in [
        b"".to_vec(),
        b"{".to_vec(),
        b"null".to_vec(),
        vec![b' '; MAX_BYTES + 1],
        b"{\"format\":\"first\",\"format\":\"second\"}".to_vec(),
    ] {
        assert!(
            !assess(
                &malformed,
                &request,
                &result,
                &pins,
                &BTreeMap::new(),
                &[],
                None
            )
            .accepted
        );
        assert!(
            !assess(
                &bundle,
                &malformed,
                &result,
                &pins,
                &BTreeMap::new(),
                &[],
                None
            )
            .accepted
        );
        assert!(
            !assess(
                &bundle,
                &request,
                &malformed,
                &pins,
                &BTreeMap::new(),
                &[],
                None
            )
            .accepted
        );
    }
    let mut nested = "0".to_string();
    for _ in 0..200 {
        nested = format!("[{nested}]");
    }
    assert!(
        !assess(
            nested.as_bytes(),
            &request,
            &result,
            &pins,
            &BTreeMap::new(),
            &[],
            None
        )
        .evidence_verified
    );
}

#[test]
fn a_receipt_transport_cannot_substitute_optional_nulls_or_unknown_profiles() {
    let data = corpus();
    let row = &data["cases"][0];
    let pins: Pins = serde_json::from_value(row["pins"].clone()).unwrap();
    let request = bytes(row, "request");
    let result = bytes(row, "result");
    let original: Value = serde_json::from_slice(&bytes(row, "bundle")).unwrap();
    for (field, value) in [
        ("format", json!("other-profile")),
        ("foreign_receipts", json!([{}])),
    ] {
        let mut altered = original.clone();
        altered[field] = value;
        assert!(
            !assess(
                &serde_json::to_vec(&altered).unwrap(),
                &request,
                &result,
                &pins,
                &BTreeMap::new(),
                &[],
                None
            )
            .evidence_verified
        );
    }
    let mut altered = original;
    altered["agreement"]["extensions"]["agencyreceipts.ai.task_acceptance"]["deadline"] =
        Value::Null;
    assert!(
        !assess(
            &serde_json::to_vec(&altered).unwrap(),
            &request,
            &result,
            &pins,
            &BTreeMap::new(),
            &[],
            None
        )
        .evidence_verified
    );
}
