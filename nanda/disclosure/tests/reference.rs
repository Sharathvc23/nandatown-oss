use base64::{Engine, engine::general_purpose::STANDARD};
use nanda_task_evidence::document::{self, Input, Output};
use serde_json::Value;
#[test]
fn original_selected_redactor_and_native_frame_match() {
    let raw = include_bytes!("reference/disclosure-reference.json");
    let data: Value = serde_json::from_slice(raw).unwrap();
    let provenance: Value =
        serde_json::from_str(include_str!("reference/PROVENANCE.json")).unwrap();
    assert_eq!(
        nanda_action_gate::digest(raw),
        provenance["reference_sha256"]
    );
    for c in data["cases"].as_array().unwrap() {
        let input: Input = serde_json::from_value(c["input"].clone()).unwrap();
        let output: Output = serde_json::from_value(c["output"].clone()).unwrap();
        assert_eq!(document::redact(&input).unwrap(), output);
        document::assess(&input, &output).unwrap();
    }
    for c in data["refusals"].as_array().unwrap() {
        if let Ok(input) = serde_json::from_value::<Input>(c["input"].clone()) {
            assert!(document::redact(&input).is_err());
        }
    }
    let f = &data["native_frame"];
    nanda_delegation::verify_signature(
        nanda_disclosure::APPROVAL,
        &f["body"],
        f["signature"].as_str().unwrap(),
        f["public_key"].as_str().unwrap(),
    )
    .unwrap();
    let input = Input {
        data: STANDARD.encode("abc"),
        spans: vec![],
    };
    let mut output = document::redact(&input).unwrap();
    output.source_sha256 = "0".repeat(64);
    assert!(document::assess(&input, &output).is_err());
}
