//! Owner-managed native LOCP policy, challenge, submission and read-back.
use super::actions::NativeGate;
use crate::{auth::Claims, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::Path,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nanda_locp::native::{Config, Registry};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;
type Http = Result<Json<Value>, Response>;
fn failure(reason: &'static str) -> Response {
    let status = if reason == "action_version_conflict" {
        StatusCode::PRECONDITION_FAILED
    } else if matches!(reason, "action_store_unavailable" | "action_commit_unknown") {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(json!({"code":reason}))).into_response()
}
fn owner(claims: &Claims) -> Result<Uuid, Response> {
    claims.user_uuid().map_err(IntoResponse::into_response)
}
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/nanda/locp", get(read).post(set))
        .route("/api/nanda/locp/revoke", post(revoke))
        .route("/api/nanda/locp/challenge", post(challenge))
        .route("/api/nanda/locp/submission", post(submit))
        .route("/api/nanda/locp/challenge/{id}", get(read_challenge))
}
async fn read(claims: Claims, Extension(gate): Extension<Arc<NativeGate>>) -> Http {
    let state = gate.read(owner(&claims)?).await.map_err(failure)?;
    let registry = Registry::read(&state).map_err(failure)?;
    Ok(Json(
        json!({"owner_revision":state.revision,"registry":registry}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Set {
    expected_revision: u64,
    config: Config,
}
async fn set(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Set>,
) -> Http {
    let owner = owner(&claims)?;
    gate.mutate(owner, Some(req.expected_revision), |state, _, _| {
        Registry::set(state, req.config, chrono::Utc::now().timestamp())
    })
    .await
    .map_err(failure)?;
    Ok(Json(
        json!({"owner_revision":gate.read(owner).await.map_err(failure)?.revision}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    expected_revision: u64,
}
async fn revoke(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Revision>,
) -> Http {
    let owner = owner(&claims)?;
    gate.mutate(owner, Some(req.expected_revision), |state, _, _| {
        Registry::revoke(state)
    })
    .await
    .map_err(failure)?;
    Ok(Json(
        json!({"owner_revision":gate.read(owner).await.map_err(failure)?.revision}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    expected_revision: u64,
    operation_id: Uuid,
}
async fn challenge(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Challenge>,
) -> Http {
    let result = gate
        .mutate(
            owner(&claims)?,
            Some(req.expected_revision),
            |state, _, _| {
                Registry::challenge(
                    state,
                    req.operation_id,
                    Uuid::new_v4(),
                    chrono::Utc::now().timestamp(),
                )
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(
        serde_json::to_value(result).map_err(|_| failure("locp_journal"))?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    expected_revision: u64,
    challenge_id: Uuid,
    document: Value,
    disclosures: Value,
}
async fn submit(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Submission>,
) -> Http {
    let result = gate
        .mutate(
            owner(&claims)?,
            Some(req.expected_revision),
            |state, _, _| {
                Registry::submit(
                    state,
                    req.challenge_id,
                    req.document,
                    req.disclosures,
                    chrono::Utc::now().timestamp(),
                )
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(
        serde_json::to_value(result).map_err(|_| failure("locp_journal"))?,
    ))
}
async fn read_challenge(
    claims: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Path(id): Path<Uuid>,
) -> Http {
    let owner = gate.read(owner(&claims)?).await.map_err(failure)?;
    let registry = Registry::read(&owner).map_err(failure)?;
    let c = registry
        .challenges
        .get(&id)
        .ok_or_else(|| failure("locp_challenge_missing"))?;
    Ok(Json(
        serde_json::to_value(c).map_err(|_| failure("locp_journal"))?,
    ))
}
