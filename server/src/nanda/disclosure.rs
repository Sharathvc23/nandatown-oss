//! Owner consent/configuration and native state-credential document APIs.
use super::actions::{NativeGate, failure};
use crate::{auth::Claims, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::State,
    response::Response,
    routing::{get, post},
};
use nanda_action_gate::{Result, need};
use nanda_delegation::Signed;
use nanda_disclosure::{Package, Registry, Subject, TransferPolicy};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;
type Http = std::result::Result<Json<Value>, Response>;
fn owner(c: &Claims) -> std::result::Result<Uuid, Response> {
    c.sub.parse().map_err(|_| failure("disclosure_owner"))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configure {
    expected_revision: u64,
    control_plane_id: Uuid,
    subject: Subject,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    expected_revision: u64,
    agent_id: Uuid,
    policy: TransferPolicy,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Consent {
    expected_revision: u64,
    task_id: Uuid,
    approval: Signed,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Withdrawal {
    expected_revision: u64,
    approval: Signed,
    withdrawal: Signed,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    expected_revision: u64,
    task_id: Uuid,
    state: String,
}
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/nanda/disclosure/owner", get(journal))
        .route("/api/nanda/disclosure/configuration", post(configure))
        .route("/api/nanda/disclosure/policy", post(policy))
        .route("/api/nanda/disclosure/consent", post(consent))
        .route("/api/nanda/disclosure/withdrawal", post(withdraw))
        .route("/api/nanda/disclosure/status", post(status))
}
async fn journal(c: Claims, Extension(g): Extension<Arc<NativeGate>>) -> Http {
    let o = g.read(owner(&c)?).await.map_err(failure)?;
    Ok(Json(
        json!({"owner_revision":o.revision,"journal":Registry::read(&o).map_err(failure)?}),
    ))
}
async fn configure(
    c: Claims,
    Extension(g): Extension<Arc<NativeGate>>,
    Json(r): Json<Configure>,
) -> Http {
    g.mutate(owner(&c)?, Some(r.expected_revision), |o, _, _| {
        Registry::configure(
            o,
            r.control_plane_id,
            r.subject,
            chrono::Utc::now().timestamp(),
        )
    })
    .await
    .map_err(failure)?;
    Ok(Json(json!({"configured":true})))
}
async fn policy(
    State(app): State<AppState>,
    c: Claims,
    Extension(g): Extension<Arc<NativeGate>>,
    Json(r): Json<Policy>,
) -> Http {
    let id = owner(&c)?;
    owned(&app, r.agent_id, id).await.map_err(failure)?;
    g.mutate(id, Some(r.expected_revision), |o, _, _| {
        Registry::policy(o, r.agent_id, r.policy, chrono::Utc::now().timestamp())
    })
    .await
    .map_err(failure)?;
    Ok(Json(json!({"configured":true})))
}
async fn consent(
    c: Claims,
    Extension(g): Extension<Arc<NativeGate>>,
    Json(r): Json<Consent>,
) -> Http {
    let link = g
        .mutate(owner(&c)?, Some(r.expected_revision), |o, _, s| {
            Registry::register(o, r.task_id, r.approval, s, chrono::Utc::now().timestamp())
        })
        .await
        .map_err(failure)?;
    Ok(Json(json!({"approval_digest":link})))
}
async fn withdraw(
    c: Claims,
    Extension(g): Extension<Arc<NativeGate>>,
    Json(r): Json<Withdrawal>,
) -> Http {
    g.mutate(owner(&c)?, Some(r.expected_revision), |o, _, _| {
        Registry::withdraw(o, r.approval, r.withdrawal, chrono::Utc::now().timestamp())
    })
    .await
    .map_err(failure)?;
    Ok(Json(json!({"withdrawn":true})))
}
async fn status(
    c: Claims,
    Extension(g): Extension<Arc<NativeGate>>,
    Json(r): Json<Status>,
) -> Http {
    g.mutate(owner(&c)?, Some(r.expected_revision), |o, _, _| {
        Registry::status(o, r.task_id, &r.state)
    })
    .await
    .map_err(failure)?;
    Ok(Json(json!({"state":r.state})))
}
async fn owned(app: &AppState, agent: Uuid, owner: Uuid) -> Result<()> {
    let found: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND owner_id=$2 AND deleted_at IS NULL)",
    )
    .bind(agent)
    .bind(owner)
    .fetch_one(&app.db)
    .await
    .map_err(|_| "native_agent_unavailable")?;
    need(found, "native_agent_unavailable")
}
async fn owner_for(app: &AppState, agent: Uuid) -> Result<Uuid> {
    sqlx::query_scalar("SELECT owner_id FROM agents WHERE id=$1 AND deleted_at IS NULL")
        .bind(agent)
        .fetch_optional(&app.db)
        .await
        .map_err(|_| "native_agent_unavailable")?
        .ok_or("native_agent_unavailable")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepare {
    pub expected_revision: u64,
    pub task_id: Uuid,
    pub input: nanda_task_evidence::document::Input,
    pub output: nanda_task_evidence::document::Output,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Offer {
    pub expected_revision: u64,
    pub preparation_id: Uuid,
    pub manifest: Signed,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Import {
    pub package: Package,
    pub expected_version: i64,
}
pub(crate) async fn prepare(
    app: &AppState,
    g: &NativeGate,
    agent: Uuid,
    r: Prepare,
) -> Result<Value> {
    let owner = owner_for(app, agent).await?;
    let p = g
        .mutate(owner, Some(r.expected_revision), |o, _, s| {
            Registry::prepare(
                o,
                agent,
                r.task_id,
                r.input,
                r.output,
                s,
                chrono::Utc::now().timestamp(),
            )
        })
        .await?;
    Ok(
        json!({"owner_revision":g.read(owner).await?.revision,"task_id":p.task_id,"artifact":nanda_disclosure::Artifact::from_output(&p.output),"assessment":p.assessment}),
    )
}
pub(crate) async fn offer(app: &AppState, g: &NativeGate, agent: Uuid, r: Offer) -> Result<Value> {
    let owner = owner_for(app, agent).await?;
    let m: nanda_disclosure::Manifest =
        serde_json::from_value(r.manifest.body.clone()).map_err(|_| "disclosure_shape")?;
    owned(app, m.destination_agent_id, owner).await?;
    let d = g
        .mutate(owner, Some(r.expected_revision), |o, _, s| {
            Registry::offer(
                o,
                agent,
                r.preparation_id,
                r.manifest,
                s,
                chrono::Utc::now().timestamp(),
            )
        })
        .await?;
    Ok(
        json!({"owner_revision":g.read(owner).await?.revision,"disclosure":d,"consent_required":true}),
    )
}
pub(crate) async fn context(
    app: &AppState,
    g: &NativeGate,
    agent: Uuid,
    destination: Uuid,
) -> Result<Value> {
    let owner = owner_for(app, agent).await?;
    owned(app, destination, owner).await?;
    let o = g.read(owner).await?;
    let r = Registry::read(&o)?;
    let h = nanda_delegation::Registry::read(&o)?;
    Ok(
        json!({"owner_revision":o.revision,"owner_id":owner,"tenant_id":o.tenant_id,"control_plane_id":r.control_plane_id,"subject":r.subject,"source_holder":h.holders.get(&agent),"source_policy":r.policies.get(&agent),"destination_policy":r.policies.get(&destination),"execution_authorized":false}),
    )
}
pub(crate) async fn export(
    app: &AppState,
    g: &NativeGate,
    agent: Uuid,
    id: Uuid,
    consent: &str,
) -> Result<Value> {
    let owner = owner_for(app, agent).await?;
    g.mutate(owner,None,|o,_,s|{let package=Registry::export(o,agent,id,consent,s,chrono::Utc::now().timestamp())?;let m:nanda_disclosure::Manifest=serde_json::from_value(package.manifest.body.clone()).map_err(|_|"disclosure_shape")?;let cose=nanda_disclosure::export_cose(&package,m.control_plane_id,s)?;use base64::Engine;Ok(json!({"package":package,"cose":base64::engine::general_purpose::STANDARD.encode(cose),"current_authority":"checked-at-release-only","execution_authorized":false}))}).await
}
pub(crate) async fn import(
    app: &AppState,
    g: &NativeGate,
    agent: Uuid,
    r: Import,
) -> Result<Value> {
    let owner = owner_for(app, agent).await?;
    let (settings, signer) = g.configuration()?;
    let mut tx = app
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
    let mut state = g.decode(owner, revision, &sealed)?;
    let plan = Registry::import_plan(
        &state,
        agent,
        &r.package,
        signer,
        chrono::Utc::now().timestamp(),
    )?;
    let peers:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM agents WHERE id=ANY($1) AND owner_id=$2 AND deleted_at IS NULL ORDER BY id FOR SHARE").bind(vec![plan.manifest.source_agent_id,agent]).bind(owner).fetch_all(&mut *tx).await.map_err(|_|"native_agent_unavailable")?;
    need(peers.len() == 2, "native_agent_unavailable")?;
    let version = crate::agent_state::nanda_bridge::write_disclosure(
        &mut tx,
        agent,
        &plan,
        r.expected_version,
        app,
    )
    .await?;
    Registry::record_import(&mut state, &plan, version)?;
    state.check(owner, settings.tenant_id, signer)?;
    if state.revision != revision as u64 {
        let count=sqlx::query("UPDATE nanda_action_owners SET revision=$2,sealed_state=$3 WHERE owner_id=$1 AND revision=$4").bind(owner).bind(state.revision as i64).bind(NativeGate::seal(&state)?).bind(revision).execute(&mut *tx).await.map_err(|_|"action_store_unavailable")?.rows_affected();
        need(count == 1, "action_version_conflict")?;
    }
    tx.commit().await.map_err(|_| "action_commit_unknown")?;
    Ok(
        json!({"key":plan.key,"version":version,"identical_retry":plan.replay.is_some(),"consent_checked":true,"policies_checked":true,"execution_authorized":false}),
    )
}
