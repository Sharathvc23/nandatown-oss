//! Native MCP action admission. One encrypted owner row joins claim, limits,
//! extension checks and signed evidence; native transport performs the send.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use nanda_action_gate::{
    Admission, Call, Gate, Permit, Result as Checked, need,
    provider::Profile,
    state::{Guard, Owner, Request, Terms},
};
use nasiko_secrets::SecretsCrypto;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sm_signing::{SigAlg, Signer, load_signer};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{auth::Claims, state::AppState};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub connector_id: Uuid,
    pub tool: String,
    pub profile: Profile,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub format: String,
    pub tenant_id: Uuid,
    pub bindings: Vec<Binding>,
}

impl Settings {
    pub fn parse(raw: &[u8]) -> Checked<Self> {
        let value = nanda_action_gate::parse(raw)?;
        let settings: Self = serde_json::from_value(value).map_err(|_| "action_configuration")?;
        need(
            settings.format == "nanda.action-bindings/1"
                && !settings.tenant_id.is_nil()
                && !settings.bindings.is_empty()
                && settings.bindings.len() <= 32,
            "action_configuration",
        )?;
        let mut seen = std::collections::BTreeSet::new();
        for b in &settings.bindings {
            need(
                !b.connector_id.is_nil()
                    && nanda_action_gate::label(&b.tool)
                    && seen.insert((b.connector_id, &b.tool)),
                "action_configuration",
            )?;
            b.profile.validate()?;
            let url = reqwest::Url::parse(&b.profile.endpoint).map_err(|_| "action_endpoint")?;
            need(
                matches!(url.scheme(), "http" | "https")
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "action_endpoint",
            )?;
        }
        Ok(settings)
    }

    fn binding(&self, connector: Uuid, tool: &str) -> Option<&Binding> {
        self.bindings
            .iter()
            .find(|p| p.connector_id == connector && p.tool == tool)
    }
}

/// Only trusted server assembly constructs a gate/signing handle. This type
/// has no Debug implementation and never stores a private key in the journal.
pub struct NativeGate {
    db: PgPool,
    settings: Checked<Settings>,
    signer: Option<Arc<dyn Signer>>,
    guards: Vec<Arc<dyn Guard>>,
    flow_timeout_secs: i64,
}

impl NativeGate {
    pub fn new(
        db: PgPool,
        settings: Settings,
        signer: Arc<dyn Signer>,
        flow_timeout_secs: i64,
    ) -> Checked<Self> {
        let settings =
            Settings::parse(&serde_json::to_vec(&settings).map_err(|_| "action_configuration")?)?;
        need(flow_timeout_secs > 0, "action_configuration")?;
        Ok(Self {
            db,
            settings: Ok(settings),
            signer: Some(signer),
            guards: vec![],
            flow_timeout_secs,
        })
    }

    pub fn with_guards(mut self, guards: Vec<Arc<dyn Guard>>) -> Self {
        self.guards = guards;
        self
    }

    pub(super) fn configuration(&self) -> Checked<(&Settings, &dyn Signer)> {
        Ok((
            self.settings
                .as_ref()
                .map_err(|_| "action_configuration_unavailable")?,
            self.signer.as_deref().ok_or("action_signer_unavailable")?,
        ))
    }

    fn crypto(owner: Uuid) -> Checked<SecretsCrypto> {
        SecretsCrypto::try_for_user(owner).map_err(|_| "action_encryption_unavailable")
    }

    fn aad(owner: Uuid, revision: u64) -> String {
        format!("nanda-action-owner/1/{owner}/{revision}")
    }

    pub(super) fn decode(&self, owner: Uuid, revision: i64, sealed: &str) -> Checked<Owner> {
        let (settings, signer) = self.configuration()?;
        need(revision > 0, "action_journal_version")?;
        let raw = Self::crypto(owner)?
            .decrypt_with_aad(sealed, Self::aad(owner, revision as u64).as_bytes())
            .map_err(|_| "action_journal_unreadable")?;
        need(raw.len() <= 4 * 1024 * 1024, "action_journal_limit")?;
        let state: Owner = serde_json::from_str(&raw).map_err(|_| "action_journal_shape")?;
        state.check(owner, settings.tenant_id, signer)?;
        need(state.revision == revision as u64, "action_journal_version")?;
        Ok(state)
    }

    pub(super) fn seal(state: &Owner) -> Checked<String> {
        let raw = serde_json::to_string(state).map_err(|_| "action_journal_shape")?;
        need(raw.len() <= 4 * 1024 * 1024, "action_journal_limit")?;
        Ok(Self::crypto(state.owner_id)?
            .encrypt_with_aad(&raw, Self::aad(state.owner_id, state.revision).as_bytes()))
    }

    pub async fn read(&self, owner: Uuid) -> Checked<Owner> {
        let row: Option<(i64, String)> = sqlx::query_as(
            "SELECT revision,sealed_state FROM nanda_action_owners WHERE owner_id=$1",
        )
        .bind(owner)
        .fetch_optional(&self.db)
        .await
        .map_err(|_| "action_store_unavailable")?;
        let (revision, sealed) = row.ok_or("action_owner_not_initialized")?;
        self.decode(owner, revision, &sealed)
    }

    pub async fn mutate<T>(
        &self,
        owner: Uuid,
        expected: Option<u64>,
        f: impl FnOnce(&mut Owner, &Settings, &dyn Signer) -> Checked<T>,
    ) -> Checked<T> {
        self.mutate_checked(owner, expected, None, f).await
    }

    async fn mutate_checked<T>(
        &self,
        owner: Uuid,
        expected: Option<u64>,
        call: Option<(&Call, Uuid)>,
        f: impl FnOnce(&mut Owner, &Settings, &dyn Signer) -> Checked<T>,
    ) -> Checked<T> {
        let (settings, signer) = self.configuration()?;
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|_| "action_store_unavailable")?;
        let row: Option<(i64, String)> = sqlx::query_as(
            "SELECT revision,sealed_state FROM nanda_action_owners WHERE owner_id=$1 FOR UPDATE",
        )
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| "action_store_unavailable")?;
        let (revision, sealed) = row.ok_or("action_owner_not_initialized")?;
        let mut state = self.decode(owner, revision, &sealed)?;
        if let Some((call, operation)) = call {
            let flow = call.flow.as_deref().ok_or("verified_flow_required")?;
            let mut agents = nanda_delegation::Registry::agents_for_claim(
                &state,
                operation,
                chrono::Utc::now().timestamp(),
            )?;
            if !agents.contains(&call.agent) {
                agents.push(call.agent);
                agents.sort();
            }
            let live:Vec<Uuid>=sqlx::query_scalar("SELECT a.id FROM agents a JOIN flow_participants fp ON fp.agent_id=a.id JOIN flows f ON f.flow_id=fp.flow_id WHERE a.id=ANY($1) AND a.owner_id=$2 AND a.deleted_at IS NULL AND f.flow_id=$3 AND f.user_id=$2 AND f.status='running' AND f.created_at>now()-make_interval(secs=>$4) ORDER BY a.id FOR SHARE OF a,fp,f")
                .bind(&agents).bind(call.owner).bind(flow).bind(self.flow_timeout_secs as f64).fetch_all(&mut *tx).await.map_err(|_|"native_flow_unavailable")?;
            need(live.len() == agents.len(), "native_lineage_unavailable")?;
        }
        need(
            expected.is_none_or(|v| v == state.revision),
            "action_version_conflict",
        )?;
        let result = f(&mut state, settings, signer)?;
        state.check(owner, settings.tenant_id, signer)?;
        if state.revision != revision as u64 {
            need(state.revision > revision as u64, "action_journal_version")?;
            let updated = sqlx::query("UPDATE nanda_action_owners SET revision=$2,sealed_state=$3 WHERE owner_id=$1 AND revision=$4")
                .bind(owner).bind(state.revision as i64).bind(Self::seal(&state)?).bind(revision)
                .execute(&mut *tx).await.map_err(|_|"action_store_unavailable")?;
            need(updated.rows_affected() == 1, "action_version_conflict")?;
        }
        tx.commit().await.map_err(|_| "action_commit_unknown")?;
        Ok(result)
    }

    async fn initialize(&self, owner: Uuid, maximum: u64, expires: i64) -> Checked<Owner> {
        let (settings, signer) = self.configuration()?;
        let state = Owner::new(
            owner,
            settings.tenant_id,
            signer,
            maximum,
            expires,
            chrono::Utc::now().timestamp(),
        )?;
        let row = sqlx::query("INSERT INTO nanda_action_owners(owner_id,revision,sealed_state) VALUES($1,1,$2) ON CONFLICT DO NOTHING")
            .bind(owner).bind(Self::seal(&state)?).execute(&self.db).await.map_err(|_|"action_store_unavailable")?;
        if row.rows_affected() == 1 {
            return Ok(state);
        }
        let held = self.read(owner).await?;
        need(
            held.max_actions == maximum && held.expires_at == expires,
            "owner_already_initialized",
        )?;
        Ok(held)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    operation_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    holder_proof: Option<String>,
}

#[async_trait::async_trait]
impl Gate for NativeGate {
    async fn admit(&self, offered: &Call) -> Checked<Admission> {
        let (settings, _) = self.configuration()?;
        if settings.binding(offered.connector, &offered.tool).is_none() {
            need(
                offered.arguments.get("_nanda_action").is_none(),
                "unconfigured_action_profile",
            )?;
            return Ok(Admission::Unprotected);
        }
        need(offered.generic_transport, "unsupported_action_transport")?;

        let mut arguments = offered
            .arguments
            .as_object()
            .ok_or("action_arguments")?
            .clone();
        let metadata: Metadata = serde_json::from_value(
            arguments
                .remove("_nanda_action")
                .ok_or("action_reference_required")?,
        )
        .map_err(|_| "action_metadata")?;
        need(
            metadata
                .holder_proof
                .as_ref()
                .is_none_or(|p| p.len() <= 8192),
            "action_metadata",
        )?;
        let call = Call {
            arguments: Value::Object(arguments),
            ..offered.clone()
        };
        let meta = serde_json::to_value(&metadata).map_err(|_| "action_metadata")?;
        let id = metadata.operation_id;
        let result = self
            .mutate_checked(
                call.owner,
                None,
                Some((&call, id)),
                |state, settings, signer| {
                    let op = state.operations.get(&id).ok_or("operation_missing")?;
                    let p = state.policies.get(&op.policy_id).ok_or("policy_missing")?;
                    need(
                        settings
                            .binding(call.connector, &call.tool)
                            .is_some_and(|b| b.profile == p.profile),
                        "provider_pin_changed",
                    )?;
                    state.claim(
                        signer,
                        &call,
                        id,
                        &meta,
                        &self.guards,
                        chrono::Utc::now().timestamp(),
                    )
                },
            )
            .await;
        match result {
            Ok(Some(arguments)) => {
                let occurrence = arguments["occurrence_key"]
                    .as_str()
                    .ok_or("claim_shape")?
                    .to_owned();
                Ok(Admission::Send(Permit {
                    owner: call.owner,
                    operation: id,
                    occurrence,
                    arguments,
                }))
            }
            Ok(None) => {
                let state = self.read(call.owner).await?;
                let op = state.operations.get(&id).ok_or("operation_missing")?;
                Ok(Admission::Replay(
                    json!({"format":nanda_action_gate::PROFILE,"operation_id":id,
                    "occurrence_key":op.occurrence_key,"may_send":false,"state":op.state,"provider_response":op.response}),
                ))
            }
            Err(reason) => {
                // A failed admission's transaction rolled back. A separate
                // denial can append evidence, but cannot consume an allowance.
                let _ = self
                    .mutate(call.owner, None, |state, _, signer| {
                        nanda_earned_scope::Registry::record_block(
                            state,
                            id,
                            reason,
                            signer,
                            chrono::Utc::now().timestamp(),
                        )?;
                        let policy = state
                            .operations
                            .get(&id)
                            .map(|o| o.policy_id)
                            .unwrap_or(Uuid::nil());
                        state.decision(
                            signer,
                            id,
                            policy,
                            "denied",
                            json!({"format":nanda_action_gate::PROFILE,"reason":reason}),
                            chrono::Utc::now().timestamp(),
                        )?;
                        state.bump()
                    })
                    .await;
                Err(reason)
            }
        }
    }

    async fn retain(&self, permit: Permit, response: Option<Value>) -> Checked<()> {
        self.mutate(permit.owner, None, |state, _, _| {
            need(
                state
                    .operations
                    .get(&permit.operation)
                    .is_some_and(|op| op.occurrence_key == permit.occurrence),
                "claim_binding",
            )?;
            state.retain(permit.operation, response)
        })
        .await
    }
}

/// Read trusted startup configuration. A present malformed configuration is a
/// rejecting gate, not silent feature disablement. Secret text is never logged.
pub fn from_env(db: PgPool, flow_timeout_secs: i64) -> Option<Arc<NativeGate>> {
    let profiles = match std::env::var("NANDA_ACTION_PROFILES") {
        Err(std::env::VarError::NotPresent) => return None,
        Ok(v) => Ok(v),
        Err(_) => Err("action_configuration"),
    };
    let settings = profiles.and_then(|s| Settings::parse(s.as_bytes()));
    let signer = std::env::var("NANDA_ACTION_SIGNING_KEY")
        .ok()
        .and_then(|v| STANDARD.decode(v).ok())
        .and_then(|v| load_signer(SigAlg::Ed25519, &v).ok())
        .map(Arc::from);
    Some(Arc::new(NativeGate {
        db,
        settings,
        signer,
        guards: vec![
            Arc::new(nanda_locp::native::LocpGuard),
            Arc::new(nanda_delegation::DelegationGuard),
            Arc::new(nanda_earned_scope::EarnedScopeGuard),
        ],
        flow_timeout_secs,
    }))
}

pub(crate) fn failure(reason: &'static str) -> Response {
    let status = match reason {
        "action_version_conflict" => StatusCode::PRECONDITION_FAILED,
        "action_owner_not_initialized" | "operation_missing" | "policy_missing" => {
            StatusCode::NOT_FOUND
        }
        "owner_already_initialized" | "idempotency_conflict" => StatusCode::CONFLICT,
        "disclosure_store_unavailable"
        | "action_store_unavailable"
        | "action_commit_unknown"
        | "action_encryption_unavailable"
        | "action_configuration_unavailable"
        | "action_signer_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    };
    (status, Json(json!({"code":reason}))).into_response()
}

type Http<T> = std::result::Result<Json<T>, Response>;

pub fn router(state: &AppState, gate: Arc<NativeGate>) -> Router<AppState> {
    Router::new()
        .route("/api/nanda/actions/owner", get(read_owner).post(initialize))
        .route("/api/nanda/actions/policy", post(policy))
        .route("/api/nanda/actions/prepare", post(prepare))
        .route("/api/nanda/actions/fence", post(adopt))
        .route("/api/nanda/actions/recovery", post(recovery))
        .merge(super::locp::routes())
        .merge(super::delegation::routes())
        .merge(super::disclosure::routes())
        .merge(super::earned_scope::routes())
        .layer(Extension(gate))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::auth::require_auth,
        ))
}

fn owner(claims: &Claims) -> std::result::Result<Uuid, Response> {
    claims.user_uuid().map_err(IntoResponse::into_response)
}

async fn read_owner(claims: Claims, Extension(gate): Extension<Arc<NativeGate>>) -> Http<Owner> {
    Ok(Json(gate.read(owner(&claims)?).await.map_err(failure)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Initialize {
    max_actions: u64,
    expires_at: i64,
}
async fn initialize(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Initialize>,
) -> Http<Owner> {
    Ok(Json(
        gate.initialize(owner(&claims)?, req.max_actions, req.expires_at)
            .await
            .map_err(failure)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRequest {
    expected_revision: u64,
    terms: Terms,
}
async fn policy(
    State(state): State<AppState>,
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<PolicyRequest>,
) -> Http<Owner> {
    let owner = owner(&claims)?;
    let live:bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM agents a JOIN flows f ON f.user_id=a.owner_id JOIN flow_participants fp ON fp.flow_id=f.flow_id AND fp.agent_id=a.id WHERE a.id=$1 AND a.owner_id=$2 AND a.deleted_at IS NULL AND f.flow_id=$3 AND f.status='running')")
        .bind(req.terms.agent_id).bind(owner).bind(&req.terms.flow_id).fetch_one(&state.db).await.map_err(|_|failure("native_flow_unavailable"))?;
    if !live {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({"code":"native_owner_or_flow_refused"})),
        )
            .into_response());
    }
    gate.mutate(owner, Some(req.expected_revision), |state, settings, _| {
        let binding = settings
            .binding(req.terms.connector_id, &req.terms.tool)
            .ok_or("provider_not_configured")?;
        state.put_policy(
            req.terms,
            binding.profile.clone(),
            chrono::Utc::now().timestamp(),
        )
    })
    .await
    .map_err(failure)?;
    Ok(Json(gate.read(owner).await.map_err(failure)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    expected_revision: u64,
    operation_id: Uuid,
    policy_id: Uuid,
    request: Request,
    expires_at: i64,
}
async fn prepare(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Prepare>,
) -> Http<Owner> {
    let owner = owner(&claims)?;
    gate.mutate(owner, Some(req.expected_revision), |state, _, _| {
        state
            .prepare(
                req.operation_id,
                req.policy_id,
                req.request,
                req.expires_at,
                chrono::Utc::now().timestamp(),
            )
            .map(|_| ())
    })
    .await
    .map_err(failure)?;
    Ok(Json(gate.read(owner).await.map_err(failure)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Adopt {
    expected_revision: u64,
    policy_id: Uuid,
    receipt: Value,
    signature: String,
}
async fn adopt(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Adopt>,
) -> Http<Owner> {
    let owner = owner(&claims)?;
    gate.mutate(owner, Some(req.expected_revision), |state, _, _| {
        state.adopt(req.policy_id, req.receipt, req.signature)
    })
    .await
    .map_err(failure)?;
    Ok(Json(gate.read(owner).await.map_err(failure)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    expected_revision: u64,
    finish: bool,
}
async fn recovery(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Recovery>,
) -> Http<Owner> {
    let owner = owner(&claims)?;
    gate.mutate(owner, Some(req.expected_revision), |state, _, _| {
        if req.finish {
            state.finish_recovery()
        } else {
            state.begin_recovery()
        }
    })
    .await
    .map_err(failure)?;
    Ok(Json(gate.read(owner).await.map_err(failure)?))
}
