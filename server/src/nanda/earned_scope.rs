//! Owner-authenticated management; native ACT row locking, encryption and CAS.
use super::actions::{NativeGate, failure};
use crate::{auth::Claims, state::AppState};
use axum::{
    Extension, Json, Router,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nanda_earned_scope::{Config, Registry, Stratum, TestKind};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

type Http = Result<Json<Value>, Response>;
fn owner(claims: &Claims) -> Result<Uuid, Response> {
    claims.user_uuid().map_err(IntoResponse::into_response)
}
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/nanda/earned-scope", get(read).post(set))
        .route("/api/nanda/earned-scope/revoke", post(revoke))
        .route("/api/nanda/earned-scope/bind", post(bind))
        .route("/api/nanda/earned-scope/approve", post(approve))
        .route("/api/nanda/earned-scope/test", post(test))
        .route("/api/nanda/earned-scope/observation", post(observe))
}
async fn read(claims: Claims, Extension(gate): Extension<Arc<NativeGate>>) -> Http {
    let state = gate.read(owner(&claims)?).await.map_err(failure)?;
    Ok(Json(
        json!({"owner_revision":state.revision,"registry":Registry::read(&state).map_err(failure)?}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Set {
    expected_revision: u64,
    scope_id: Uuid,
    config: Config,
}
async fn set(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Set>,
) -> Http {
    let revision = gate
        .mutate(
            owner(&claims)?,
            Some(req.expected_revision),
            |state, _, _| {
                Registry::set(
                    state,
                    req.scope_id,
                    req.config,
                    chrono::Utc::now().timestamp(),
                )?;
                Ok(state.revision)
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(json!({"owner_revision":revision})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeRequest {
    expected_revision: u64,
    scope_id: Uuid,
}
async fn revoke(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<ScopeRequest>,
) -> Http {
    let revision = gate
        .mutate(
            owner(&claims)?,
            Some(req.expected_revision),
            |state, _, _| {
                Registry::revoke(state, req.scope_id)?;
                Ok(state.revision)
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(json!({"owner_revision":revision})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bind {
    expected_revision: u64,
    scope_id: Uuid,
    policy_id: Uuid,
}
async fn bind(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Bind>,
) -> Http {
    let revision = gate
        .mutate(
            owner(&claims)?,
            Some(req.expected_revision),
            |state, _, _| {
                Registry::bind(
                    state,
                    req.policy_id,
                    req.scope_id,
                    chrono::Utc::now().timestamp(),
                )?;
                Ok(state.revision)
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(json!({"owner_revision":revision})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    expected_revision: u64,
    operation_id: Uuid,
}
async fn approve(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Approve>,
) -> Http {
    let revision = gate
        .mutate(
            owner(&claims)?,
            Some(req.expected_revision),
            |state, _, _| {
                Registry::approve(state, req.operation_id, chrono::Utc::now().timestamp())?;
                Ok(state.revision)
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(json!({"owner_revision":revision})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestRequest {
    expected_revision: u64,
    scope_id: Uuid,
    kind: TestKind,
    stratum: Stratum,
}
async fn test(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<TestRequest>,
) -> Http {
    let value = gate
        .mutate(
            owner(&claims)?,
            Some(req.expected_revision),
            |state, _, _| {
                let test = Registry::test(
                    state,
                    req.scope_id,
                    Uuid::new_v4(),
                    req.kind,
                    req.stratum,
                    chrono::Utc::now().timestamp(),
                )?;
                Ok(json!({"owner_revision":state.revision,"test":test}))
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(value))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    expected_revision: u64,
    receipt: Box<serde_json::value::RawValue>,
}
async fn observe(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Observation>,
) -> Http {
    // Preserve offered bytes until the strict receipt parser has checked them.
    // A serde Value would erase duplicate members before verification.
    let raw = req.receipt.get().as_bytes();
    let value = gate
        .mutate(
            owner(&claims)?,
            Some(req.expected_revision),
            |state, _, signer| {
                let inserted =
                    Registry::ingest(state, raw, signer, chrono::Utc::now().timestamp())?;
                Ok(json!({"owner_revision":state.revision,"inserted":inserted}))
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(value))
}
