//! Regression test for persisting `--writable` on the ad-hoc `POST /api/containers`
//! deploy path.
//!
//! That path used to mount the volume from the request without recording it on
//! the `agents` row, so every later restart/update/rollback — all of which read
//! the flag back from the row — silently dropped the mount and lost the agent's
//! files. It now sources the flag from the catalog and writes the effective
//! value back.
//!
//! (Surfacing `--writable` on the *other* on-ramps — GitHub clone, and the
//! catalog toggle/detail wire shape — is a separate change and is not covered
//! here.)
//!
//! Requires infra (Postgres :5432, Redis, S3):
//!   cargo test -p nasiko-server --test writable_deploy -- --test-threads=1

mod common;

use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;

async fn init_admin(server: &common::TestServer) -> Uuid {
    let body: Value = server
        .client
        .post(server.url("/api/auth/initialize-admin"))
        .json(&json!({"username": "admin", "email": "admin@test.local"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    body["user_id"].as_str().unwrap().parse().unwrap()
}

async fn seed_agent(server: &common::TestServer, owner_id: Uuid, name: &str) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (name, owner_id, image, status) \
         VALUES ($1, $2, 'nasiko/echo:1.0.0', 'running') RETURNING id",
    )
    .bind(name)
    .bind(owner_id)
    .fetch_one(&server.db)
    .await
    .unwrap()
}

async fn stored(server: &common::TestServer, agent_id: Uuid) -> (bool, Option<String>) {
    sqlx::query_as::<_, (bool, Option<String>)>(
        "SELECT writable, writable_path FROM agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_one(&server.db)
    .await
    .unwrap()
}

async fn deploy(server: &common::TestServer, user_id: Uuid, body: Value) -> reqwest::Response {
    common::as_superuser(
        server.client.post(server.url("/api/containers")),
        &user_id.to_string(),
        "admin",
    )
    .json(&body)
    .send()
    .await
    .unwrap()
}

#[tokio::test]
#[serial]
async fn deploy_persists_writable_so_restart_keeps_the_mount() {
    let server = common::TestServer::start().await;
    let uid = init_admin(&server).await;
    let agent_id = seed_agent(&server, uid, "wr-deploy").await;

    let res = deploy(
        &server,
        uid,
        json!({
            "image": "nasiko/echo:1.0.0",
            "name": "wr-deploy",
            "writable": true,
            "writable_path": "/app/data",
        }),
    )
    .await;
    assert!(
        res.status().is_success(),
        "deploy should succeed, got {}",
        res.status()
    );

    // The whole point: restart/update/rollback read these back from the row.
    let (writable, path) = stored(&server, agent_id).await;
    assert!(writable, "deploy --writable must persist writable=true");
    assert_eq!(path.as_deref(), Some("/app/data"));

    server.cleanup().await;
}

#[tokio::test]
#[serial]
async fn deploy_records_effective_ports_before_acknowledging() {
    let server = common::TestServer::start().await;
    let uid = init_admin(&server).await;
    let agent = seed_agent(&server, uid, "explicit-recovery-port").await;
    let response = deploy(
        &server,
        uid,
        json!({"image":"nasiko/echo:1.0.0", "name":"explicit-recovery-port", "ports":[8080,9090]}),
    )
    .await;
    let status = response.status();
    let stored: Option<(Vec<i32>, Option<String>)> = sqlx::query_as(
        "SELECT spec_ports, spec_image FROM agent_deployments WHERE agent_id=$1 ORDER BY created_at DESC LIMIT 1",
    ).bind(agent).fetch_optional(&server.db).await.unwrap();
    let specs = server.runtime.deployed_specs();
    server.cleanup().await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert_eq!(specs.len(), 1);
    assert_eq!(specs[0].ports, vec![8080, 9090]);
    assert_eq!(
        stored,
        Some((vec![8080, 9090], Some(specs[0].image.clone()))),
        "201 must include the exact durable endpoint inputs used by native restart and startup recovery"
    );
}

#[tokio::test]
#[serial]
async fn deploy_reports_unconfirmed_tracking_after_runtime_acceptance() {
    let server = common::TestServer::start().await;
    let uid = init_admin(&server).await;
    seed_agent(&server, uid, "port-tracking-refusal").await;
    sqlx::raw_sql("CREATE FUNCTION refuse_deployment_tracking() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic tracking refusal'; END; $$; CREATE TRIGGER refuse_tracking BEFORE INSERT ON agent_deployments FOR EACH ROW EXECUTE FUNCTION refuse_deployment_tracking();")
        .execute(&server.db).await.unwrap();
    let response = deploy(
        &server,
        uid,
        json!({"image":"nasiko/echo:1.0.0", "name":"port-tracking-refusal", "ports":[8080]}),
    )
    .await;
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    let deployed = server.runtime.deployed_specs().len();
    server.cleanup().await;
    assert_eq!(
        deployed, 1,
        "A tracking refusal cannot claim that no workload was deployed"
    );
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "deployment_tracking_persistence_unconfirmed");
    assert_eq!(body["reconciliation_required"], true);
}

#[tokio::test]
#[serial]
async fn stopped_agent_restart_retains_explicit_ports_across_two_cycles() {
    let server = common::TestServer::start().await;
    let uid = init_admin(&server).await;
    let agent = seed_agent(&server, uid, "repeat-recovery-port").await;
    let response = deploy(
        &server,
        uid,
        json!({"image":"nasiko/echo:1.0.0", "name":"repeat-recovery-port", "ports":[8080,9090]}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    for _ in 0..2 {
        let stop = common::as_superuser(
            server
                .client
                .post(server.url(&format!("/api/containers/{agent}/stop"))),
            &uid.to_string(),
            "admin",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(stop.status(), reqwest::StatusCode::OK);
        let restart = common::as_superuser(
            server
                .client
                .post(server.url(&format!("/api/containers/{agent}/restart"))),
            &uid.to_string(),
            "admin",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(restart.status(), reqwest::StatusCode::OK);
        let specs = server.runtime.deployed_specs();
        assert_eq!(specs.last().unwrap().ports, vec![8080, 9090]);
    }
    assert_eq!(server.runtime.deployed_specs().len(), 3);
    server.cleanup().await;
}

#[tokio::test]
#[serial]
async fn deploy_refuses_success_when_catalog_write_fails() {
    let server = common::TestServer::start().await;
    let uid = init_admin(&server).await;
    let agent = seed_agent(&server, uid, "wr-write-error").await;
    sqlx::raw_sql("CREATE FUNCTION reject_writable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic catalog refusal'; END; $$; CREATE TRIGGER refuse_writable BEFORE UPDATE ON agents FOR EACH ROW WHEN (NEW.writable) EXECUTE FUNCTION reject_writable();")
        .execute(&server.db).await.unwrap();
    let response = deploy(&server, uid, json!({"image":"nasiko/echo:1.0.0", "name":"wr-write-error", "writable":true, "writable_path":"/app/data"})).await;
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    let (writable, _) = stored(&server, agent).await;
    let deployed = server.runtime.deployed_specs().len();
    server.cleanup().await;
    assert_eq!(
        deployed, 1,
        "the runtime deploy happened; failure must not claim no effect"
    );
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "deployment_catalog_persistence_unconfirmed");
    assert_eq!(body["reconciliation_required"], true);
    assert!(!writable);
}

#[tokio::test]
#[serial]
async fn deploy_refuses_success_when_catalog_update_affects_no_rows() {
    let server = common::TestServer::start().await;
    let uid = init_admin(&server).await;
    let agent = seed_agent(&server, uid, "wr-no-row").await;
    sqlx::raw_sql("CREATE FUNCTION suppress_writable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$; CREATE TRIGGER suppress_writable BEFORE UPDATE ON agents FOR EACH ROW WHEN (NEW.writable) EXECUTE FUNCTION suppress_writable();")
        .execute(&server.db).await.unwrap();
    let response = deploy(&server, uid, json!({"image":"nasiko/echo:1.0.0", "name":"wr-no-row", "writable":true, "writable_path":"/app/data"})).await;
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    let (writable, _) = stored(&server, agent).await;
    server.cleanup().await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "deployment_catalog_persistence_unconfirmed");
    assert_eq!(body["reconciliation_required"], true);
    assert!(!writable);
}

#[tokio::test]
#[serial]
async fn deploy_waits_for_catalog_commit_before_acknowledging() {
    use std::time::Duration;
    let server = common::TestServer::start().await;
    let uid = init_admin(&server).await;
    let agent = seed_agent(&server, uid, "wr-lock").await;
    let external = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(server.db.connect_options().as_ref().clone())
        .await
        .unwrap();
    let mut lock = external.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(82421)")
        .execute(&mut *lock)
        .await
        .unwrap();
    // Hold only the post-deploy writable write; unrelated admission writes may proceed.
    sqlx::raw_sql("CREATE FUNCTION hold_writable_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(82421); RETURN NEW; END; $$; CREATE TRIGGER hold_writable_commit BEFORE UPDATE ON agents FOR EACH ROW WHEN (NEW.writable) EXECUTE FUNCTION hold_writable_commit();")
        .execute(&server.db).await.unwrap();
    let request = common::as_superuser(server.client.post(server.url("/api/containers")), &uid.to_string(), "admin")
        .json(&json!({"image":"nasiko/echo:1.0.0", "name":"wr-lock", "writable":true, "writable_path":"/app/data"}));
    let mut pending = tokio::spawn(async move { request.send().await.unwrap() });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'UPDATE agents SET url = COALESCE%')")
                .fetch_one(&external).await.unwrap();
            if blocked { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("catalog update must reach the held commit gate");
    assert_eq!(
        server.runtime.deployed_specs().len(),
        1,
        "runtime deploy must precede the blocked catalog write"
    );
    let early = tokio::time::timeout(Duration::from_secs(1), &mut pending).await;
    let premature = early.is_ok();
    lock.rollback().await.unwrap();
    let response = match early {
        Ok(result) => result.unwrap(),
        Err(_) => tokio::time::timeout(Duration::from_secs(10), pending)
            .await
            .unwrap()
            .unwrap(),
    };
    let status = response.status();
    let (writable, path) = stored(&server, agent).await;
    external.close().await;
    server.cleanup().await;
    assert!(
        !premature,
        "201 must wait for the durable catalog write while its commit is held"
    );
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert!(writable);
    assert_eq!(path.as_deref(), Some("/app/data"));
}

#[tokio::test]
#[serial]
async fn deploy_unregistered_image_retains_legacy_success() {
    let server = common::TestServer::start().await;
    let uid = init_admin(&server).await;
    let response = deploy(
        &server,
        uid,
        json!({"image":"nasiko/echo:1.0.0", "name":"wr-unregistered"}),
    )
    .await;
    let status = response.status();
    let deployed = server.runtime.deployed_specs().len();
    server.cleanup().await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert_eq!(deployed, 1);
}
