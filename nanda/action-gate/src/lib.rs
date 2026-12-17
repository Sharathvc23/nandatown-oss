//! A selected ACT owner contract inside the native MCP sender.
//! State transitions perform no network I/O. Callers commit the mutated owner
//! state and its signed decision together before sending. Replays never send.
#![forbid(unsafe_code)]

pub mod evidence;
pub mod provider;
pub mod state;

use serde_json::Value;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, &'static str>;
pub const PROFILE: &str = "nanda.action-gate/1";
pub const MAX_BYTES: usize = 262_144;
pub const MAX_INTEGER: u64 = (1_u64 << 53) - 1;

pub fn need(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}

pub fn label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| (33..=126).contains(&b))
}

pub fn hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn canonical(v: &Value) -> Result<Vec<u8>> {
    sm_signing::canonicalize(v).map_err(|_| "canonical_json")
}

pub fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

pub fn parse(raw: &[u8]) -> Result<Value> {
    need(!raw.is_empty() && raw.len() <= MAX_BYTES, "input_limit")?;
    let v = sm_signing::parse_json_strict(raw).map_err(|_| "malformed_json")?;
    let mut todo = vec![(&v, 0)];
    let mut nodes = 0;
    while let Some((v, depth)) = todo.pop() {
        nodes += 1;
        need(depth <= 24 && nodes <= 20_000, "input_limit")?;
        match v {
            Value::Array(a) => todo.extend(a.iter().map(|v| (v, depth + 1))),
            Value::Object(o) => todo.extend(o.values().map(|v| (v, depth + 1))),
            _ => (),
        }
    }
    Ok(v)
}

/// ACT's owner-anchored occurrence identity; transport IDs/accounts are absent.
pub fn occurrence(owner: &str, tenant: &str, job: &str, operation: &str) -> Result<String> {
    need(
        [owner, tenant, job, operation].iter().all(|s| label(s)),
        "occurrence_binding",
    )?;
    Ok(digest(&canonical(
        &serde_json::json!({"owner_id":owner,"tenant_id":tenant,
        "job_id":job,"operation_id":operation}),
    )?))
}

/// Native identity/context already authenticated by the gateway. Never build
/// this from offered evidence in the server implementation.
#[derive(Clone, Debug)]
pub struct Call {
    pub owner: Uuid,
    pub generic_transport: bool,
    pub agent: Uuid,
    pub connector: Uuid,
    pub endpoint: String,
    pub flow: Option<String>,
    pub tool: String,
    pub arguments: Value,
    pub http: Option<HttpContext>,
}

/// Trusted native entry-point context, never deserialized from offered data.
/// This version binds canonical JSON request semantics, not raw wire spacing.
#[derive(Clone)]
pub struct HttpContext {
    pub method: String,
    pub path: String,
    pub body_digest: String,
    pub token_digest: String,
    pub proof: Option<String>,
}
impl std::fmt::Debug for HttpContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpContext { .. }")
    }
}

/// A fresh claim is a one-use in-process capability, deliberately not Clone or
/// Deserialize. A stored replay contains no instance of this type.
pub struct Permit {
    pub owner: Uuid,
    pub operation: Uuid,
    pub occurrence: String,
    pub arguments: Value,
}

pub enum Admission {
    Unprotected,
    Replay(Value),
    Send(Permit),
}

/// Injection into the existing dispatcher. The implementation owns admission
/// state, not transport. Failure to retain a response leaves the claim unknown.
#[async_trait::async_trait]
pub trait Gate: Send + Sync {
    async fn admit(&self, call: &Call) -> Result<Admission>;
    async fn retain(&self, permit: Permit, response: Option<Value>) -> Result<()>;
}
