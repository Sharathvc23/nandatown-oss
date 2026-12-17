//! NANDA-owned native HTTP/storage adapter, compiled inside agent_state so it
//! reuses private credential, quota, cipher, expiry and CAS implementations.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router, middleware};
use base64::{Engine, engine::general_purpose::STANDARD};
use nanda_evidence_signing::cose::MAX_ENVELOPE_BYTES;
use nanda_task_evidence::bindings::OperatorBindings;
use nanda_task_evidence::native::{
    Capsule, HeldTask, assess_capsule, held_task, verify_capsule_export,
};
use nanda_task_evidence::{Assessment, PROFILE};
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use uuid::Uuid;

use super::auth::{AgentAuth, AuthenticatedAgent, authenticate};
use super::error::StateError;
use super::payload::{BoundedPayload, PayloadCipher};
use super::peer::{PeerLimit, limit_by_peer};
use super::precondition::Precondition;
use super::repo::nanda::BoundPut;
use super::repo::{self, NewEntry, PutOutcome, Store};
use super::request::StateJson;
use super::validation::{MAX_TASK_ID_BYTES, check_name};
use crate::rate_limit::RateLimitStore;
use crate::state::AppState;

type HttpResult<T> = Result<T, Response>;
struct Settings(Result<OperatorBindings, &'static str>);

pub(crate) fn router(
    state: &AppState,
    bindings: Result<OperatorBindings, &'static str>,
) -> Router<AppState> {
    let limits = RateLimitStore::Redis(state.redis.clone());
    let auth = AgentAuth::new(
        state.db.clone(),
        &limits,
        state.config.agent_state_rate_limit_per_minute,
        state.genai_metrics.agent_ready_replicas(),
    );
    let peer = PeerLimit::new(&limits, state.config.agent_state_rate_limit_per_minute);
    // Signed artifact plus padded base64/JSON overhead; stored capsule still
    // obeys the native exact value cap independently.
    let transport = state
        .config
        .agent_state_max_body_bytes
        .max(MAX_ENVELOPE_BYTES)
        .saturating_add(2)
        .saturating_div(3)
        .saturating_mul(4)
        .saturating_add(16 * 1024);
    Router::new()
        .route(
            "/api/nanda/task-evidence/{task_id}",
            post(attach).get(download),
        )
        .route(
            "/api/nanda/task-evidence/{task_id}/assessment",
            get(assessment),
        )
        .route(
            "/api/nanda/task-evidence/{task_id}/verify-export",
            post(verify_export),
        )
        .layer(Extension(Arc::new(Settings(bindings))))
        .layer(DefaultBodyLimit::max(transport))
        .layer(middleware::from_fn_with_state(auth, authenticate))
        .layer(middleware::from_fn_with_state(peer, limit_by_peer))
}

fn bad(message: &'static str) -> Response {
    StateError::invalid(message).into_response()
}
fn missing() -> Response {
    StateError::NotFound {
        what: "task evidence",
    }
    .into_response()
}
fn bindings(settings: &Settings) -> HttpResult<&OperatorBindings> {
    settings.0.as_ref().map_err(|_|(StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"code":"evidence_unavailable","error":"operator evidence bindings unavailable"}))).into_response())
}
fn key(task_id: &str) -> String {
    format!("nanda.task-evidence/{task_id}")
}

async fn context(
    state: &AppState,
    agent: Uuid,
    task_id: &str,
    bindings: &OperatorBindings,
) -> HttpResult<(HeldTask, i64)> {
    check_name("task_id", task_id, MAX_TASK_ID_BYTES).map_err(IntoResponse::into_response)?;
    let row = repo::get_task(&state.db, agent, task_id)
        .await
        .map_err(StateError::from)
        .map_err(IntoResponse::into_response)?
        .ok_or_else(missing)?;
    let cipher = PayloadCipher::for_agent(agent).map_err(IntoResponse::into_response)?;
    let body = cipher
        .open(Store::Tasks, task_id, &row.sealed_body)
        .map_err(IntoResponse::into_response)?;
    let held = held_task(
        &agent.to_string(),
        task_id,
        row.context_id
            .as_deref()
            .ok_or_else(|| bad("native task context required"))?,
        body.get(),
        bindings,
    )
    .map_err(bad)?;
    Ok((held, row.version))
}

async fn retained(
    state: &AppState,
    agent: Uuid,
    task_id: &str,
    held: &HeldTask,
) -> HttpResult<(Box<RawValue>, Capsule, i64)> {
    let key = key(task_id);
    let row = repo::get_kv(&state.db, agent, &key)
        .await
        .map_err(StateError::from)
        .map_err(IntoResponse::into_response)?
        .ok_or_else(missing)?;
    let raw = PayloadCipher::for_agent(agent)
        .map_err(IntoResponse::into_response)?
        .open(Store::Kv, &key, &row.sealed_value)
        .map_err(IntoResponse::into_response)?;
    let capsule: Capsule =
        serde_json::from_str(raw.get()).map_err(|_| bad("invalid retained evidence"))?;
    if !capsule.matches(held) {
        return Err(bad("retained evidence context differs"));
    }
    Ok((raw, capsule, row.version))
}

fn inspect(
    capsule: &Capsule,
    held: &HeldTask,
    bindings: &OperatorBindings,
) -> HttpResult<Assessment> {
    assess_capsule(bindings, held, capsule).map_err(bad)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offered {
    bundle: String,
    request: String,
    result: String,
}

async fn attach(
    State(state): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Path(task_id): Path<String>,
    Extension(settings): Extension<Arc<Settings>>,
    headers: HeaderMap,
    precondition: Precondition,
    StateJson(offered): StateJson<Offered>,
) -> HttpResult<Response> {
    let bindings = bindings(&settings)?;
    if !headers.contains_key(header::IF_MATCH) {
        return Err(bad("If-Match is required for evidence attachment"));
    }
    let (held, task_version) = context(&state, agent, &task_id, bindings).await?;
    let capsule = Capsule {
        format: PROFILE.into(),
        owner_agent_id: held.owner_agent_id.clone(),
        provider_agent_id: held.provider_agent_id.clone(),
        binding_revision: held.binding_revision.clone(),
        pins: held.pins.clone(),
        bundle: offered.bundle,
        request: offered.request,
        result: offered.result,
    };
    let report = inspect(&capsule, &held, bindings)?;
    if !report.evidence_verified {
        return Err(bad(report.reason));
    }
    let entry_key = key(&task_id);
    if let Some(row) = repo::get_kv(&state.db, agent, &entry_key)
        .await
        .map_err(StateError::from)
        .map_err(IntoResponse::into_response)?
    {
        let raw = PayloadCipher::for_agent(agent)
            .map_err(IntoResponse::into_response)?
            .open(Store::Kv, &entry_key, &row.sealed_value)
            .map_err(IntoResponse::into_response)?;
        let old: Capsule =
            serde_json::from_str(raw.get()).map_err(|_| bad("invalid retained evidence"))?;
        if old == capsule {
            return Ok(Json(
                json!({"version":row.version,"identical_retry":true,"assessment":report}),
            )
            .into_response());
        }
        return Err((StatusCode::CONFLICT,Json(json!({"code":"evidence_conflict","error":"different evidence is already attached"}))).into_response());
    }
    let raw = serde_json::value::to_raw_value(&capsule).map_err(|_| bad("evidence encoding"))?;
    let bounded = BoundedPayload::new(&raw, state.config.agent_state_max_body_bytes)
        .map_err(IntoResponse::into_response)?;
    let sealed = PayloadCipher::for_agent(agent)
        .map_err(IntoResponse::into_response)?
        .seal(Store::Kv, &entry_key, &bounded);
    let entry = NewEntry {
        key: &entry_key,
        sealed_value: &sealed,
    };
    match repo::nanda::put(&state.db,agent,&task_id,task_version,&entry,precondition,state.config.agent_state_ttl_days)
        .await.map_err(StateError::from).map_err(IntoResponse::into_response)? {
        BoundPut::Evidence(PutOutcome::Stored(stamp))=>Ok(Json(json!({"version":stamp.version,"identical_retry":false,"assessment":report})).into_response()),
        BoundPut::Evidence(PutOutcome::VersionConflict {current_version})=>Err(StateError::VersionConflict {current_version}.into_response()),
        BoundPut::ParentChanged {current_version}=>Err((StatusCode::PRECONDITION_FAILED,
            Json(json!({"code":"task_version_conflict","error":"parent task changed","current_version":current_version}))).into_response()),
    }
}

async fn download(
    State(state): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Path(task_id): Path<String>,
    Extension(settings): Extension<Arc<Settings>>,
) -> HttpResult<Response> {
    let bindings = bindings(&settings)?;
    let (held, _) = context(&state, agent, &task_id, bindings).await?;
    let (raw, _, version) = retained(&state, agent, &task_id, &held).await?;
    let mut response = Json(raw).into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{version}\"")).map_err(|_| bad("evidence version"))?,
    );
    Ok(response)
}

async fn assessment(
    State(state): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Path(task_id): Path<String>,
    Extension(settings): Extension<Arc<Settings>>,
) -> HttpResult<Response> {
    let bindings = bindings(&settings)?;
    let (held, _) = context(&state, agent, &task_id, bindings).await?;
    let (_, capsule, _) = retained(&state, agent, &task_id, &held).await?;
    Ok(Json(inspect(&capsule, &held, bindings)?).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    artifact: String,
}

async fn verify_export(
    State(state): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Path(task_id): Path<String>,
    Extension(settings): Extension<Arc<Settings>>,
    StateJson(offered): StateJson<Export>,
) -> HttpResult<Response> {
    let bindings = bindings(&settings)?;
    let (held, _) = context(&state, agent, &task_id, bindings).await?;
    let (raw, _, _) = retained(&state, agent, &task_id, &held).await?;
    if offered.artifact.len() > (MAX_ENVELOPE_BYTES + 2) / 3 * 4 {
        return Err(bad("export size"));
    }
    let artifact = STANDARD
        .decode(&offered.artifact)
        .map_err(|_| bad("export encoding"))?;
    if STANDARD.encode(&artifact) != offered.artifact {
        return Err(bad("export encoding"));
    }
    let (report, payload) = verify_capsule_export(bindings, &held, &artifact).map_err(bad)?;
    if payload != raw.get().as_bytes() {
        return Err(bad("export differs from retained task evidence"));
    }
    Ok(
        Json(json!({"signature_verified":true,"task_bound":true,"assessment":report}))
            .into_response(),
    )
}

/// Reuse private native state-token and peer/agent quota middleware for broker
/// proposals. No owner-session route or activation privilege is opened here.
pub(crate) fn broker_router(
    state: &AppState,
    gate: Arc<crate::nanda::actions::NativeGate>,
) -> Router<AppState> {
    let limits = RateLimitStore::Redis(state.redis.clone());
    let auth = AgentAuth::new(
        state.db.clone(),
        &limits,
        state.config.agent_state_rate_limit_per_minute,
        state.genai_metrics.agent_ready_replicas(),
    );
    let peer = PeerLimit::new(&limits, state.config.agent_state_rate_limit_per_minute);
    Router::new()
        .route("/api/nanda/document/prepare", post(document_prepare))
        .route("/api/nanda/document/offer", post(document_offer))
        .route(
            "/api/nanda/document/context/{destination}",
            get(document_context),
        )
        .route(
            "/api/nanda/document/export/{id}/{consent}",
            get(document_export),
        )
        .route("/api/nanda/document/import", post(document_import))
        .route("/api/nanda/agent-broker/propose", post(broker_propose))
        .route(
            "/api/nanda/agent-broker/candidates/{parent}",
            get(broker_candidates),
        )
        .route("/api/nanda/agent-broker/proposal/{id}", get(broker_read))
        .layer(Extension(gate))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(auth, authenticate))
        .layer(middleware::from_fn_with_state(peer, limit_by_peer))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerProposal {
    expected_revision: u64,
    delegation: nanda_delegation::Signed,
}
fn broker_failure(reason: &'static str) -> Response {
    crate::nanda::actions::failure(reason)
}

async fn broker_propose(
    State(app): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Extension(gate): Extension<Arc<crate::nanda::actions::NativeGate>>,
    StateJson(req): StateJson<BrokerProposal>,
) -> HttpResult<Json<serde_json::Value>> {
    crate::nanda::delegation::agent_propose(
        &app,
        &gate,
        agent,
        req.expected_revision,
        req.delegation,
    )
    .await
    .map(Json)
    .map_err(broker_failure)
}
async fn broker_candidates(
    State(app): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Extension(gate): Extension<Arc<crate::nanda::actions::NativeGate>>,
    Path(parent): Path<Uuid>,
) -> HttpResult<Json<serde_json::Value>> {
    crate::nanda::delegation::agent_candidates(&app, &gate, agent, parent)
        .await
        .map(Json)
        .map_err(broker_failure)
}
async fn broker_read(
    State(app): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Extension(gate): Extension<Arc<crate::nanda::actions::NativeGate>>,
    Path(id): Path<Uuid>,
) -> HttpResult<Json<serde_json::Value>> {
    crate::nanda::delegation::agent_read(&app, &gate, agent, id)
        .await
        .map(Json)
        .map_err(broker_failure)
}

async fn document_prepare(
    State(app): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Extension(g): Extension<Arc<crate::nanda::actions::NativeGate>>,
    StateJson(r): StateJson<crate::nanda::disclosure::Prepare>,
) -> HttpResult<Json<serde_json::Value>> {
    crate::nanda::disclosure::prepare(&app, &g, agent, r)
        .await
        .map(Json)
        .map_err(broker_failure)
}
async fn document_offer(
    State(app): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Extension(g): Extension<Arc<crate::nanda::actions::NativeGate>>,
    StateJson(r): StateJson<crate::nanda::disclosure::Offer>,
) -> HttpResult<Json<serde_json::Value>> {
    crate::nanda::disclosure::offer(&app, &g, agent, r)
        .await
        .map(Json)
        .map_err(broker_failure)
}
async fn document_context(
    State(app): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Extension(g): Extension<Arc<crate::nanda::actions::NativeGate>>,
    Path(dest): Path<Uuid>,
) -> HttpResult<Json<serde_json::Value>> {
    crate::nanda::disclosure::context(&app, &g, agent, dest)
        .await
        .map(Json)
        .map_err(broker_failure)
}
async fn document_export(
    State(app): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Extension(g): Extension<Arc<crate::nanda::actions::NativeGate>>,
    Path((id, consent)): Path<(Uuid, String)>,
) -> HttpResult<Json<serde_json::Value>> {
    crate::nanda::disclosure::export(&app, &g, agent, id, &consent)
        .await
        .map(Json)
        .map_err(broker_failure)
}
async fn document_import(
    State(app): State<AppState>,
    AuthenticatedAgent(agent): AuthenticatedAgent,
    Extension(g): Extension<Arc<crate::nanda::actions::NativeGate>>,
    StateJson(r): StateJson<crate::nanda::disclosure::Import>,
) -> HttpResult<Json<serde_json::Value>> {
    crate::nanda::disclosure::import(&app, &g, agent, r)
        .await
        .map(Json)
        .map_err(broker_failure)
}
/// Narrow native cipher/CAS bridge; callers hold the owner authority row lock.
pub(crate) async fn write_disclosure(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent: Uuid,
    plan: &nanda_disclosure::ImportPlan,
    expected: i64,
    app: &AppState,
) -> nanda_action_gate::Result<i64> {
    let raw = serde_json::value::to_raw_value(&plan.value).map_err(|_| "disclosure_payload")?;
    let bounded = BoundedPayload::new(&raw, app.config.agent_state_max_body_bytes)
        .map_err(|_| "disclosure_payload_limit")?;
    let cipher = PayloadCipher::for_agent(agent).map_err(|_| "disclosure_encryption")?;
    let sealed = cipher.seal(Store::Kv, &plan.key, &bounded);
    repo::nanda::import_disclosure(
        tx,
        repo::nanda::ImportWrite {
            agent,
            entry: &NewEntry {
                key: &plan.key,
                sealed_value: &sealed,
            },
            expected,
            replay: plan.replay.as_ref().map(|v| v.version),
            ttl: app.config.agent_state_ttl_days,
            cipher: &cipher,
            value: &plan.value,
        },
    )
    .await
}
