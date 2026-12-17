//! Intentionally public deterministic test keys; original-byte parity is
//! checked independently against externally recorded LOCP artifacts.
use nanda_locp::{
    Policy, Trust, day,
    native::{Challenge, Config},
    replay, sha,
};
use serde_json::{Value, json};
use sm_signing::{SigAlg, load_signer};
use std::collections::BTreeMap;
pub fn reference() -> Value {
    serde_json::from_str(include_str!("../reference/locp-reference.json")).unwrap()
}
pub fn config(expires_at: i64) -> Config {
    let d = reference();
    let c = &d["cases"][0];
    Config {
        policy: c["policy"].clone(),
        signed_policy: c["signed_policy"].clone(),
        expires_at,
        max_fact_age: 60,
        trust: Trust {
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
            required_attesters: ["action.digest", "action.resource", "action.quantity"]
                .into_iter()
                .map(|p| (p.into(), vec!["observer".into()]))
                .collect(),
            optional_attesters: BTreeMap::from([(
                "review.approved".into(),
                vec!["reviewer".into()],
            )]),
        },
    }
}
pub fn submission(
    challenge: &Challenge,
    now: i64,
    edits: BTreeMap<String, Value>,
    review: Option<bool>,
) -> (Value, Value) {
    let mut facts = challenge.expected_facts.clone();
    facts.extend(edits);
    if let Some(v) = review {
        facts.insert("review.approved".into(), json!(v));
    }
    let mut disclosures = Vec::new();
    let mut leaves = Vec::new();
    let mut attesters = BTreeMap::new();
    for (index, (path, value)) in facts.iter().enumerate() {
        let (name, seed) = if path.starts_with("review.") {
            ("reviewer", 13)
        } else {
            ("observer", 12)
        };
        let signer = load_signer(SigAlg::Ed25519, &[seed; 32]).unwrap();
        let mut body = json!({"purpose":"locp-fact/1","attester":name,"subject":challenge.subject,"path":path,"value":value,"observed_at":chrono::DateTime::from_timestamp(now,0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Secs,true)});
        let sig = hex::encode(
            signer
                .sign(&nanda_action_gate::canonical(&body).unwrap())
                .unwrap(),
        );
        body.as_object_mut().unwrap().remove("purpose");
        body["sig"] = json!(sig);
        let salt = format!("{index:032x}");
        leaves.push(sha(&json!({"path":path,"value":value,"salt":salt})).unwrap());
        attesters.insert(path.clone(), name);
        disclosures.push(json!({"attestation":body,"salt":salt}));
    }
    leaves.sort();
    let on = chrono::DateTime::from_timestamp(now, 0)
        .unwrap()
        .date_naive()
        .to_string();
    let p = Policy::load(&challenge.snapshot.policy, day(&on).unwrap()).unwrap();
    let (outcome, trace) = replay(&p, &facts).unwrap();
    (
        json!({"type":"locp-verdict/1","subject":challenge.subject,"rule_id":p.rule_id,"policy":challenge.snapshot.signed_policy,"as_of":on,"inputs":{"leaves":leaves,"commitment":sha(&json!(leaves)).unwrap(),"attesters":attesters},"outcome":outcome,"trace":sha(&trace).unwrap(),"audience":challenge.audience,"nonce":challenge.nonce}),
        Value::Array(disclosures),
    )
}
