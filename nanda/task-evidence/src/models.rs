use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Agreement {
    pub profile: String,
    pub kind: String,
    pub task_id: String,
    pub task_digest: String,
    pub requester_did: String,
    pub requester_principal_did: String,
    pub provider_did: String,
    pub provider_principal_did: String,
    pub decision_did: String,
    pub criteria: Value,
    pub criteria_digest: String,
    pub policy: String,
    pub deadline: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Delivery {
    pub profile: String,
    pub kind: String,
    pub task_id: String,
    pub agreement: String,
    pub criteria_digest: String,
    pub revision: serde_json::Number,
    pub previous_delivery: Option<String>,
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub external_receipts: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Artifact {
    pub id: String,
    pub digest: String,
    pub size: serde_json::Number,
    pub media_type: String,
    #[serde(rename = "ref")]
    pub reference: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Decision {
    pub profile: String,
    pub kind: String,
    pub task_id: String,
    pub agreement: String,
    pub delivery: String,
    pub decision: String,
    pub accepted_artifacts: Vec<String>,
    pub results: Vec<CriterionResult>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CriterionResult {
    pub criterion_id: String,
    pub status: String,
    pub evidence_digests: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dispute {
    pub profile: String,
    pub kind: String,
    pub task_id: String,
    pub agreement: String,
    pub target: String,
    pub evidence_digests: Vec<String>,
}
