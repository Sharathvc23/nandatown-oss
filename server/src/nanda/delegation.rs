//! Owner-managed holder pins, inactive broker proposals and explicit activation.
use super::actions::NativeGate;
use crate::{auth::Claims, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nanda_delegation::{Delegation, Limits, Registry, Signed};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;
type Http = Result<Json<Value>, Response>;
fn failure(reason: &'static str) -> Response {
    let status = match reason {
        "action_version_conflict" => StatusCode::PRECONDITION_FAILED,
        "action_store_unavailable" | "action_commit_unknown" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    };
    (status, Json(json!({"code":reason}))).into_response()
}
fn owner(c: &Claims) -> Result<Uuid, Response> {
    c.user_uuid().map_err(IntoResponse::into_response)
}
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/nanda/delegation", get(read))
        .route("/api/nanda/delegation/holder", post(holder))
        .route("/api/nanda/delegation/limits", post(limits))
        .route("/api/nanda/delegation/propose", post(propose))
        .route("/api/nanda/delegation/activate", post(activate))
        .route("/api/nanda/delegation/withdraw", post(withdraw))
        .route("/api/nanda/delegation/{id}", get(proposal))
        .route("/api/nanda/broker/candidates/{parent}", get(candidates))
}
async fn read(c: Claims, Extension(gate): Extension<Arc<NativeGate>>) -> Http {
    let state = gate.read(owner(&c)?).await.map_err(failure)?;
    Ok(Json(
        json!({"owner_revision":state.revision,"registry":Registry::read(&state).map_err(failure)?}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HolderRequest {
    expected_revision: u64,
    agent_id: Uuid,
    public_key: String,
    expires_at: i64,
    #[serde(default)]
    revoked: bool,
}
async fn holder(
    State(app): State<AppState>,
    c: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<HolderRequest>,
) -> Http {
    let owner = owner(&c)?;
    let owned: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND owner_id=$2 AND deleted_at IS NULL)",
    )
    .bind(req.agent_id)
    .bind(owner)
    .fetch_one(&app.db)
    .await
    .map_err(|_| failure("native_agent_unavailable"))?;
    if !owned {
        return Err(failure("native_agent_unavailable"));
    }
    let result = gate
        .mutate(owner, Some(req.expected_revision), |state, _, _| {
            Registry::holder(
                state,
                req.agent_id,
                req.public_key,
                req.expires_at,
                req.revoked,
                chrono::Utc::now().timestamp(),
            )
        })
        .await
        .map_err(failure)?;
    Ok(Json(
        serde_json::to_value(result).map_err(|_| failure("delegation_journal"))?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsRequest {
    expected_revision: u64,
    limits: Limits,
}
async fn limits(
    c: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<LimitsRequest>,
) -> Http {
    let owner = owner(&c)?;
    gate.mutate(owner, Some(req.expected_revision), |state, _, _| {
        Registry::set_limits(state, req.limits)
    })
    .await
    .map_err(failure)?;
    Ok(Json(
        json!({"owner_revision":gate.read(owner).await.map_err(failure)?.revision}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Propose {
    expected_revision: u64,
    delegation: Signed,
}
async fn propose(
    State(app): State<AppState>,
    c: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Propose>,
) -> Http {
    let owner = owner(&c)?;
    let t: Delegation = serde_json::from_value(req.delegation.body.clone())
        .map_err(|_| failure("delegation_shape"))?;
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM agents a JOIN flow_participants fp ON fp.agent_id=a.id JOIN flows f ON f.flow_id=fp.flow_id WHERE a.id=ANY($1) AND a.owner_id=$2 AND a.deleted_at IS NULL AND f.flow_id=$3 AND f.user_id=$2 AND f.status='running'").bind(vec![t.parent_agent_id,t.child_agent_id]).bind(owner).bind(&t.flow_id).fetch_one(&app.db).await.map_err(|_|failure("native_agent_unavailable"))?;
    if count != 2 {
        return Err(failure("native_agent_unavailable"));
    }
    let result = gate
        .mutate(owner, Some(req.expected_revision), |state, _, signer| {
            Registry::propose(
                state,
                req.delegation,
                signer,
                chrono::Utc::now().timestamp(),
            )
        })
        .await
        .map_err(failure)?;
    Ok(Json(
        serde_json::to_value(result).map_err(|_| failure("delegation_journal"))?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase {
    expected_revision: u64,
    child_policy_id: Uuid,
}
async fn activate(
    c: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Phase>,
) -> Http {
    let result = gate
        .mutate(
            owner(&c)?,
            Some(req.expected_revision),
            |state, _, signer| {
                Registry::activate(
                    state,
                    req.child_policy_id,
                    signer,
                    chrono::Utc::now().timestamp(),
                )
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(
        serde_json::to_value(result).map_err(|_| failure("delegation_journal"))?,
    ))
}
async fn withdraw(
    c: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Json(req): Json<Phase>,
) -> Http {
    let result = gate
        .mutate(
            owner(&c)?,
            Some(req.expected_revision),
            |state, _, signer| {
                Registry::withdraw(
                    state,
                    req.child_policy_id,
                    signer,
                    chrono::Utc::now().timestamp(),
                )
            },
        )
        .await
        .map_err(failure)?;
    Ok(Json(
        serde_json::to_value(result).map_err(|_| failure("delegation_journal"))?,
    ))
}
async fn proposal(
    c: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Path(id): Path<Uuid>,
) -> Http {
    let state = gate.read(owner(&c)?).await.map_err(failure)?;
    let registry = Registry::read(&state).map_err(failure)?;
    let p = registry
        .proposals
        .get(&id)
        .ok_or_else(|| failure("delegation_child_missing"))?;
    Ok(Json(
        serde_json::to_value(p).map_err(|_| failure("delegation_journal"))?,
    ))
}
async fn candidates(
    State(app): State<AppState>,
    c: Claims,
    Extension(gate): Extension<Arc<NativeGate>>,
    Path(parent): Path<Uuid>,
) -> Http {
    let owner = owner(&c)?;
    let held = gate.read(owner).await.map_err(failure)?;
    let p = held
        .policies
        .get(&parent)
        .ok_or_else(|| failure("policy_missing"))?;
    held.live(p, chrono::Utc::now().timestamp())
        .map_err(failure)?;
    let registry = Registry::read(&held).map_err(failure)?;
    let ids: Vec<Uuid> = registry
        .holders
        .values()
        .filter(|h| {
            !h.revoked
                && h.expires_at > chrono::Utc::now().timestamp()
                && h.agent_id != p.terms.agent_id
        })
        .map(|h| h.agent_id)
        .collect();
    let agents:Vec<Uuid>=sqlx::query_scalar("SELECT a.id FROM agents a JOIN flow_participants fp ON fp.agent_id=a.id WHERE a.id=ANY($1) AND a.owner_id=$2 AND a.deleted_at IS NULL AND fp.flow_id=$3 ORDER BY a.id").bind(&ids).bind(owner).bind(&p.terms.flow_id).fetch_all(&app.db).await.map_err(|_|failure("native_agent_unavailable"))?;
    let candidates:Vec<_>=agents.iter().map(|id|json!({"agent_id":id,"holder_revision":registry.holders[id].revision,"expires_at":registry.holders[id].expires_at})).collect();
    Ok(Json(
        json!({"execution_authorized":false,"parent_policy_id":parent,"candidates":candidates}),
    ))
}

/// Called only by the existing private state-token auth bridge. The owner and
/// parent identity come from its authenticated native agent, never the body.
pub(crate) async fn agent_propose(
    app: &AppState,
    gate: &NativeGate,
    agent: Uuid,
    expected: u64,
    signed: Signed,
) -> Result<Value, &'static str> {
    let t: Delegation =
        serde_json::from_value(signed.body.clone()).map_err(|_| "delegation_shape")?;
    let owner: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_id FROM agents WHERE id=$1 AND deleted_at IS NULL")
            .bind(agent)
            .fetch_optional(&app.db)
            .await
            .map_err(|_| "native_agent_unavailable")?;
    let owner = owner.ok_or("native_agent_unavailable")?;
    nanda_action_gate::need(
        t.parent_agent_id == agent && t.owner_id == owner,
        "delegation_native_caller",
    )?;
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM agents a JOIN flow_participants fp ON fp.agent_id=a.id JOIN flows f ON f.flow_id=fp.flow_id WHERE a.id=ANY($1) AND a.owner_id=$2 AND a.deleted_at IS NULL AND f.flow_id=$3 AND f.user_id=$2 AND f.status='running'").bind(vec![agent,t.child_agent_id]).bind(owner).bind(&t.flow_id).fetch_one(&app.db).await.map_err(|_|"native_agent_unavailable")?;
    nanda_action_gate::need(count == 2, "native_agent_unavailable")?;
    let result = gate
        .mutate(owner, Some(expected), |state, _, signer| {
            Registry::propose(state, signed, signer, chrono::Utc::now().timestamp())
        })
        .await?;
    Ok(
        json!({"owner_revision":gate.read(owner).await?.revision,"proposal":result,"execution_authorized":false,"activation_required":true}),
    )
}
pub(crate) async fn agent_candidates(
    app: &AppState,
    gate: &NativeGate,
    agent: Uuid,
    parent: Uuid,
) -> Result<Value, &'static str> {
    let owner: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_id FROM agents WHERE id=$1 AND deleted_at IS NULL")
            .bind(agent)
            .fetch_optional(&app.db)
            .await
            .map_err(|_| "native_agent_unavailable")?;
    let owner = owner.ok_or("native_agent_unavailable")?;
    let held = gate.read(owner).await?;
    let p = held.policies.get(&parent).ok_or("policy_missing")?;
    nanda_action_gate::need(p.terms.agent_id == agent, "delegation_native_caller")?;
    held.live(p, chrono::Utc::now().timestamp())?;
    let registry = Registry::read(&held)?;
    let holder = registry
        .holders
        .get(&agent)
        .ok_or("delegation_holder_missing")?;
    nanda_action_gate::need(
        !holder.revoked && holder.expires_at > chrono::Utc::now().timestamp(),
        "delegation_holder_revoked",
    )?;
    let ids: Vec<_> = registry
        .holders
        .values()
        .filter(|h| {
            !h.revoked && h.expires_at > chrono::Utc::now().timestamp() && h.agent_id != agent
        })
        .map(|h| h.agent_id)
        .collect();
    let agents:Vec<Uuid>=sqlx::query_scalar("SELECT a.id FROM agents a JOIN flow_participants fp ON fp.agent_id=a.id WHERE a.id=ANY($1) AND a.owner_id=$2 AND a.deleted_at IS NULL AND fp.flow_id=$3 ORDER BY a.id").bind(&ids).bind(owner).bind(&p.terms.flow_id).fetch_all(&app.db).await.map_err(|_|"native_agent_unavailable")?;
    let candidates:Vec<_>=agents.iter().map(|id|json!({"agent_id":id,"holder_revision":registry.holders[id].revision,"expires_at":registry.holders[id].expires_at})).collect();
    Ok(
        json!({"execution_authorized":false,"owner_revision":held.revision,"owner_id":owner,"tenant_id":held.tenant_id,"parent_policy_id":parent,"parent_policy_revision":p.revision,"parent_epoch":p.terms.executor_epoch,"parent_key_revision":holder.revision,"recovery_generation":held.recovery_generation,"flow_id":p.terms.flow_id,"resources":p.terms.resources,"expires_at":p.terms.expires_at,"limits":registry.limits,"candidates":candidates}),
    )
}
pub(crate) async fn agent_read(
    app: &AppState,
    gate: &NativeGate,
    agent: Uuid,
    id: Uuid,
) -> Result<Value, &'static str> {
    let owner: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_id FROM agents WHERE id=$1 AND deleted_at IS NULL")
            .bind(agent)
            .fetch_optional(&app.db)
            .await
            .map_err(|_| "native_agent_unavailable")?;
    let held = gate.read(owner.ok_or("native_agent_unavailable")?).await?;
    let registry = Registry::read(&held)?;
    let node = registry
        .proposals
        .get(&id)
        .ok_or("delegation_child_missing")?;
    let body: Delegation =
        serde_json::from_value(node.delegation.body.clone()).map_err(|_| "delegation_journal")?;
    nanda_action_gate::need(
        body.parent_agent_id == agent || body.child_agent_id == agent,
        "delegation_native_caller",
    )?;
    Ok(
        json!({"owner_revision":held.revision,"proposal":node,"execution_authorized":false,"fresh_claim_requires_holder_proof":true}),
    )
}
