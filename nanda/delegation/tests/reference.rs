use nanda_delegation::{
    DELEGATION, PROOF, RequestProof, operation_id, request_proof, verify_signature,
};
use serde_json::Value;
fn data() -> Value {
    serde_json::from_str(include_str!("reference/delegation-reference.json")).unwrap()
}
#[test]
fn original_codec_native_frames_and_server_assigned_task_id_match() {
    let d = data();
    let n = &d["native_delegation"];
    verify_signature(
        DELEGATION,
        &n["body"],
        n["signature"].as_str().unwrap(),
        d["native_parent_public"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(
        operation_id(&n["body"]).unwrap().to_string(),
        d["native_operation_id"]
    );
    let p: RequestProof = serde_json::from_value(d["native_proof_payload"].clone()).unwrap();
    let signer = sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[22; 32]).unwrap();
    assert_eq!(
        request_proof(&p, signer.as_ref()).unwrap(),
        d["native_proof"]
    );
    let legacy = &d["legacy_town_payload"];
    let sig = d["legacy_signature"].as_str().unwrap();
    let key = d["native_parent_public"].as_str().unwrap();
    verify_signature("towns.request-proof/1", legacy, sig, key).unwrap();
    assert!(verify_signature(PROOF, legacy, sig, key).is_err());
    assert!(serde_json::from_value::<RequestProof>(legacy.clone()).is_err());
    let p: Value = serde_json::from_str(include_str!("reference/PROVENANCE.json")).unwrap();
    assert_eq!(
        nanda_action_gate::digest(include_bytes!("reference/delegation-reference.json")),
        p["reference_sha256"]
    );
}
