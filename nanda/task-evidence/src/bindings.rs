//! Operator-configured mapping of existing native agent IDs to receipt keys.
//!
//! This does not authenticate a request, create a native identity, enroll a key
//! from evidence or replace native run grants/key storage. The server selects a
//! row only after its existing state-token middleware authenticates the agent.

use std::collections::BTreeMap;

use nanda_evidence_signing::PinnedKey;
use serde::Deserialize;
use serde_json::Value;
use sm_signing::{SigAlg, multikey_encode, parse_did_key, verifier_for_key};
use uuid::Uuid;

use crate::{PROFILE, need, parse};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    format: String,
    revision: String,
    agents: Vec<Agent>,
    #[serde(default)]
    revocations: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    agent_id: String,
    purpose: String,
    receipt_did: String,
}

/// Public-key trust inputs supplied by the operator, not an offered artifact.
pub struct OperatorBindings {
    revision: String,
    agents: BTreeMap<String, String>,
    revocations: Vec<Value>,
}

impl OperatorBindings {
    /// Load a bounded operator configuration. No file or network access occurs.
    ///
    /// The source is a trust decision: callers must not use artifact/request JSON
    /// here. Native IDs are canonical UUIDs; this profile accepts only strong
    /// Ed25519 did:key identities with the explicit task-evidence purpose.
    pub fn from_operator_json(raw: &[u8]) -> Result<Self, &'static str> {
        let value = parse(raw)?;
        let configuration: Configuration =
            serde_json::from_value(value).map_err(|_| "binding_configuration")?;
        need(
            configuration.format == "nanda.task-evidence-bindings/1"
                && !configuration.revision.is_empty()
                && configuration.revision.len() <= 128
                && !configuration.revision.chars().any(char::is_control)
                && !configuration.agents.is_empty()
                && configuration.agents.len() <= 128
                && configuration.revocations.len() <= 64,
            "binding_configuration",
        )?;
        let mut agents = BTreeMap::new();
        for row in configuration.agents {
            let id = Uuid::parse_str(&row.agent_id).map_err(|_| "binding_agent_id")?;
            need(
                id.to_string() == row.agent_id && row.purpose == PROFILE,
                "binding_purpose",
            )?;
            let (algorithm, public) = parse_did_key(&row.receipt_did).map_err(|_| "binding_key")?;
            need(algorithm == SigAlg::Ed25519, "binding_algorithm")?;
            verifier_for_key(algorithm, &public).map_err(|_| "binding_key")?;
            need(
                agents.insert(row.agent_id, row.receipt_did).is_none(),
                "duplicate_binding",
            )?;
        }
        Ok(Self {
            revision: configuration.revision,
            agents,
            revocations: configuration.revocations,
        })
    }

    /// Revision used for current admission. Old evidence never silently updates it.
    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Held receipt identity for an already authenticated/selected native agent.
    #[must_use]
    pub fn receipt_did(&self, native_agent_id: &str) -> Option<&str> {
        self.agents.get(native_agent_id).map(String::as_str)
    }

    /// Held known revocations, separately supplied from the evidence bundle.
    #[must_use]
    pub fn revocations(&self) -> &[Value] {
        &self.revocations
    }

    /// Select the existing signing adapter's pin from operator configuration.
    ///
    /// This is not an authentication primitive: the server passes the identity
    /// resolved from its native credential middleware, never an offered agent ID.
    pub fn cose_pin(&self, native_agent_id: &str) -> Result<PinnedKey, &'static str> {
        let did = self.receipt_did(native_agent_id).ok_or("binding_missing")?;
        let (algorithm, public) = parse_did_key(did).map_err(|_| "binding_key")?;
        let method = format!("{did}#{}", multikey_encode(algorithm, &public));
        PinnedKey::new(native_agent_id.into(), method, did.into(), public)
            .map_err(|_| "binding_key")
    }
}
