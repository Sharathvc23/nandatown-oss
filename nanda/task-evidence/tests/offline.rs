use std::{fs, path::PathBuf, process::Command};

use base64::{Engine, engine::general_purpose::STANDARD};
use nanda_task_evidence::{
    PROFILE,
    bindings::OperatorBindings,
    native::{Capsule, held_task},
};
use serde_json::{Value, json};
use sm_signing::{SigAlg, load_signer};

#[test]
fn a_separate_offline_process_distinguishes_acceptance_wrong_results_and_tampering() {
    let data: Value = serde_json::from_str(include_str!("reference/task-profile.json")).unwrap();
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nanda-offline-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&directory).unwrap();
    let executable = env!("CARGO_BIN_EXE_nanda-evidence-verify");
    for (name, status) in [
        ("correct-accepted", 0),
        ("signed-wrong-result-accepted-by-recipient", 3),
    ] {
        let row = data["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == name)
            .unwrap();
        let owner = "00000000-0000-4000-8000-000000000001";
        let provider = "00000000-0000-4000-8000-000000000002";
        let operator = json!({"format":"nanda.task-evidence-bindings/1","revision":"fixture-1","agents":[
            {"agent_id":owner,"purpose":PROFILE,"receipt_did":row["pins"]["requester_did"]},
            {"agent_id":provider,"purpose":PROFILE,"receipt_did":row["pins"]["provider_did"]}]});
        let bindings =
            OperatorBindings::from_operator_json(&serde_json::to_vec(&operator).unwrap()).unwrap();
        let body = json!({"id":"native-task","contextId":"native-context","metadata":{"nanda.task_input":{
            "format":PROFILE,"provider_agent_id":provider,"binding_revision":"fixture-1",
            "request_digest":row["pins"]["request_digest"],"agreement":row["pins"]["agreement"],"delivery":row["pins"]["delivery"]}}});
        let held = held_task(
            owner,
            "native-task",
            "native-context",
            &body.to_string(),
            &bindings,
        )
        .unwrap();
        let input: Vec<Vec<u8>> = ["bundle", "request", "result"]
            .iter()
            .map(|k| STANDARD.decode(row[*k].as_str().unwrap()).unwrap())
            .collect();
        let capsule = Capsule::new(&held, &input[0], &input[1], &input[2]).unwrap();
        let signer = load_signer(SigAlg::Ed25519, &[1; 32]).unwrap();
        let artifact = bindings
            .cose_pin(owner)
            .unwrap()
            .export_cose(
                owner,
                &serde_json::to_vec(&capsule).unwrap(),
                signer.as_ref(),
            )
            .unwrap();
        let config = directory.join("operator.json");
        let context = directory.join("held.json");
        let file = directory.join("artifact.cose");
        fs::write(&config, serde_json::to_vec(&operator).unwrap()).unwrap();
        fs::write(&context, serde_json::to_vec(&held).unwrap()).unwrap();
        fs::write(&file, &artifact).unwrap();
        let output = Command::new(executable)
            .args([&config, &context, &file])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(status));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["signature_verified"], true);
        assert_eq!(report["assessment"]["accepted"], status == 0);
        assert_eq!(report["assessment"]["execution_authorized"], false);
        let mut changed = artifact;
        *changed.last_mut().unwrap() ^= 1;
        fs::write(&file, changed).unwrap();
        assert_eq!(
            Command::new(executable)
                .args([&config, &context, &file])
                .output()
                .unwrap()
                .status
                .code(),
            Some(2)
        );
    }
    assert_eq!(
        Command::new(executable).output().unwrap().status.code(),
        Some(2)
    );
    let nonexistent = directory.join("absent");
    assert_eq!(
        Command::new(executable)
            .args([&nonexistent, &nonexistent, &nonexistent])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    fs::remove_dir_all(directory).unwrap();
}
