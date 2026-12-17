//! Installed native credential/storage path; real PG/Redis/S3, test workload runtime.
mod common;

use axum::Router;
use base64::{Engine, engine::general_purpose::STANDARD};
use common::TestServer;
use nanda_task_evidence::{PROFILE, bindings::OperatorBindings};
use reqwest::Response;
use serde_json::{Value, json};
use serial_test::serial;
use sqlx::{Connection, PgConnection};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::task::JoinHandle;
use uuid::Uuid;

struct Agent {
    id: Uuid,
    token: String,
}
struct Fixture {
    server: TestServer,
    base: String,
    worker: JoinHandle<()>,
    owner: Agent,
    provider: Agent,
    other: Agent,
    row: Value,
    operator: Value,
}

async fn agent(server: &TestServer, name: &str) -> Agent {
    let user: Uuid =
        sqlx::query_scalar("INSERT INTO users (username,email) VALUES ($1,$2) RETURNING id")
            .bind(name)
            .bind(format!("{name}@fixture.invalid"))
            .fetch_one(&server.db)
            .await
            .unwrap();
    let id:Uuid=sqlx::query_scalar("INSERT INTO agents (name,owner_id,image,status) VALUES ($1,$2,'fixture/echo:1','running') RETURNING id")
        .bind(name).bind(user).fetch_one(&server.db).await.unwrap();
    let token = nasiko_server::agent_state::mint_state_token(&server.db, id)
        .await
        .unwrap();
    Agent { id, token }
}

async fn mount(server: &TestServer, operator: &Value) -> (String, JoinHandle<()>) {
    let bindings =
        OperatorBindings::from_operator_json(&serde_json::to_vec(operator).unwrap()).unwrap();
    let app: Router = nasiko_server::nanda::with_operator_bindings(&server.state, bindings)
        .with_state(server.state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let worker = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (base, worker)
}

impl Fixture {
    async fn new(case: &str, body_limit: usize) -> Self {
        let server = TestServer::start_with(|c| {
            c.agent_state_rate_limit_per_minute = 10_000;
            c.agent_state_max_body_bytes = body_limit;
        })
        .await;
        let data: Value = serde_json::from_str(include_str!(
            "../../nanda/task-evidence/tests/reference/task-profile.json"
        ))
        .unwrap();
        let row = data["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == case)
            .unwrap()
            .clone();
        let owner = agent(&server, "evidence-owner").await;
        let provider = agent(&server, "evidence-provider").await;
        let other = agent(&server, "evidence-other").await;
        let operator = json!({"format":"nanda.task-evidence-bindings/1","revision":"fixture-1","agents":[
            {"agent_id":owner.id,"purpose":PROFILE,"receipt_did":row["pins"]["requester_did"]},
            {"agent_id":provider.id,"purpose":PROFILE,"receipt_did":row["pins"]["provider_did"]}]});
        let (base, worker) = mount(&server, &operator).await;
        let f = Self {
            server,
            base,
            worker,
            owner,
            provider,
            other,
            row,
            operator,
        };
        for actor in [&f.owner, &f.provider] {
            let response = f
                .server
                .client
                .post(format!("{}/api/agent-state/register", f.server.base_url))
                .bearer_auth(&actor.token)
                .json(&json!({"capabilities":["tasks","kv"]}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 204);
        }
        let body = json!({"id":"native-task","contextId":"native-context","status":{"state":"completed"},
            "metadata":{"retained":"yes","nanda.task_input":{"format":PROFILE,"binding_revision":"fixture-1",
                "provider_agent_id":f.provider.id,"request_digest":f.row["pins"]["request_digest"],
                "agreement":f.row["pins"]["agreement"],"delivery":f.row["pins"]["delivery"]}}});
        let response = f
            .server
            .client
            .put(format!(
                "{}/api/agent-state/tasks/native-task",
                f.server.base_url
            ))
            .bearer_auth(&f.owner.token)
            .json(&json!({"context_id":"native-context","state":"completed","body":body}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        // A second independently authenticated participant retains its own delivery.
        let result: Value =
            serde_json::from_slice(&STANDARD.decode(f.row["result"].as_str().unwrap()).unwrap())
                .unwrap();
        let response=f.server.client.put(format!("{}/api/agent-state/tasks/provider-delivery",f.server.base_url))
            .bearer_auth(&f.provider.token).json(&json!({"context_id":"native-context","state":"completed","body":{"id":"provider-delivery","result":result}})).send().await.unwrap();
        assert_eq!(response.status(), 200);
        f
    }

    fn endpoint(&self) -> String {
        format!("{}/api/nanda/task-evidence/native-task", self.base)
    }
    fn offered(&self) -> Value {
        json!({"bundle":self.row["bundle"],"request":self.row["request"],"result":self.row["result"]})
    }
    async fn attach(&self, version: &str) -> Response {
        self.server
            .client
            .post(self.endpoint())
            .bearer_auth(&self.owner.token)
            .header("If-Match", version)
            .json(&self.offered())
            .send()
            .await
            .unwrap()
    }
    async fn get(&self) -> Response {
        self.server
            .client
            .get(self.endpoint())
            .bearer_auth(&self.owner.token)
            .send()
            .await
            .unwrap()
    }
    async fn stop(self) {
        self.worker.abort();
        self.server.cleanup().await;
    }
}

#[tokio::test]
#[serial]
async fn native_attachment_retains_bytes_is_read_only_on_retry_and_verifies_export() {
    let mut f = Fixture::new("correct-accepted", 1024 * 1024).await;
    let response = f.attach("0").await;
    assert_eq!(response.status(), 200);
    let first: Value = response.json().await.unwrap();
    assert_eq!(first["assessment"]["accepted"], true);
    assert_eq!(first["assessment"]["execution_authorized"], false);
    let response = f.get().await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["etag"], "\"1\"");
    let original = response.bytes().await.unwrap();
    let capsule: Value = serde_json::from_slice(&original).unwrap();
    for field in ["bundle", "request", "result"] {
        assert_eq!(capsule[field], f.row[field]);
    }
    let response = f.attach("0").await;
    assert_eq!(response.status(), 200);
    let retry: Value = response.json().await.unwrap();
    assert_eq!(retry["identical_retry"], true);
    assert_eq!(retry["version"], first["version"]);
    let key = "nanda.task-evidence/native-task";
    let ciphertext: String =
        sqlx::query_scalar("SELECT value FROM agent_kv WHERE agent_id=$1 AND key=$2")
            .bind(f.owner.id)
            .bind(key)
            .fetch_one(&f.server.db)
            .await
            .unwrap();
    assert!(!ciphertext.contains("nanda.task-evidence"));
    assert_ne!(ciphertext.as_bytes(), original.as_ref());
    let task: Value = f
        .server
        .client
        .get(format!(
            "{}/api/agent-state/tasks/native-task",
            f.server.base_url
        ))
        .bearer_auth(&f.owner.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(task["state"], "completed");
    assert_eq!(task["body"]["metadata"]["retained"], "yes");
    let mut body = task["body"].clone();
    body["metadata"]["later_writer"] = json!("preserved");
    let update = f
        .server
        .client
        .put(format!(
            "{}/api/agent-state/tasks/native-task",
            f.server.base_url
        ))
        .bearer_auth(&f.owner.token)
        .header("If-Match", task["version"].as_i64().unwrap().to_string())
        .json(&json!({"context_id":"native-context","state":"completed","body":body}))
        .send()
        .await
        .unwrap();
    assert_eq!(update.status(), 200);
    assert_eq!(f.get().await.bytes().await.unwrap(), original);
    // A fresh router/config instance reads the same encrypted durable storage.
    f.worker.abort();
    let (base, worker) = mount(&f.server, &f.operator).await;
    f.base = base;
    f.worker = worker;
    assert_eq!(f.get().await.bytes().await.unwrap(), original);
    let bindings =
        OperatorBindings::from_operator_json(&serde_json::to_vec(&f.operator).unwrap()).unwrap();
    let pin = bindings.cose_pin(&f.owner.id.to_string()).unwrap();
    let signer = sm_signer_for_test();
    let encoded = pin
        .export_cose(&f.owner.id.to_string(), &original, signer.as_ref())
        .unwrap();
    let response = f
        .server
        .client
        .post(format!("{}/verify-export", f.endpoint()))
        .bearer_auth(&f.owner.token)
        .json(&json!({"artifact":STANDARD.encode(&encoded)}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let verified: Value = response.json().await.unwrap();
    assert_eq!(verified["task_bound"], true);
    assert_eq!(verified["assessment"]["accepted"], true);
    let mut tampered = encoded;
    *tampered.last_mut().unwrap() ^= 1;
    let response = f
        .server
        .client
        .post(format!("{}/verify-export", f.endpoint()))
        .bearer_auth(&f.owner.token)
        .json(&json!({"artifact":STANDARD.encode(tampered)}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    sqlx::query("UPDATE agent_tasks SET expires_at=now()-interval '1 second' WHERE agent_id=$1 AND task_id='native-task'")
        .bind(f.owner.id).execute(&f.server.db).await.unwrap();
    assert_eq!(f.get().await.status(), 404);
    f.stop().await;
}

fn sm_signer_for_test() -> Box<dyn sm_signing::Signer> {
    sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[1; 32]).unwrap()
}

#[tokio::test]
#[serial]
async fn signed_incorrect_result_is_retained_but_never_accepted() {
    let f = Fixture::new("signed-wrong-result-accepted-by-recipient", 1024 * 1024).await;
    let response = f.attach("0").await;
    assert_eq!(response.status(), 200);
    let report: Value = response.json().await.unwrap();
    assert_eq!(report["assessment"]["evidence_verified"], true);
    assert_eq!(report["assessment"]["correct"], false);
    assert_eq!(report["assessment"]["accepted"], false);
    assert_eq!(f.get().await.status(), 200);
    let report: Value = f
        .server
        .client
        .get(format!("{}/assessment", f.endpoint()))
        .bearer_auth(&f.owner.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(report["accepted"], false);
    f.stop().await;
}

#[tokio::test]
#[serial]
async fn native_credentials_ownership_scope_and_revocation_are_enforced() {
    let f = Fixture::new("correct-accepted", 1024 * 1024).await;
    let response = f
        .server
        .client
        .post(f.endpoint())
        .body("{")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    let gateway = nasiko_mcp_gateway::agent_tokens::mint(&f.server.db, f.owner.id)
        .await
        .unwrap();
    let response = f
        .server
        .client
        .get(f.endpoint())
        .bearer_auth(gateway)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    for actor in [&f.provider, &f.other] {
        let response = f
            .server
            .client
            .post(f.endpoint())
            .bearer_auth(&actor.token)
            .header("If-Match", "0")
            .json(&f.offered())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 404);
    }
    let response = f
        .server
        .client
        .post(f.endpoint())
        .bearer_auth(&f.owner.token)
        .json(&f.offered())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let mut injected = f.offered();
    injected["bindings"] = json!({"auto_enroll":true});
    let response = f
        .server
        .client
        .post(f.endpoint())
        .bearer_auth(&f.owner.token)
        .header("If-Match", "0")
        .json(&injected)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    nasiko_mcp_gateway::agent_tokens::revoke_scoped(
        &f.server.db,
        f.owner.id,
        nasiko_mcp_gateway::agent_tokens::TokenScope::State,
    )
    .await
    .unwrap();
    assert_eq!(f.get().await.status(), 401);
    f.stop().await;
}

async fn hold_lock(connection: &mut PgConnection, agent: Uuid, store: &str, name: &str) {
    sqlx::query("BEGIN ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(0x0A9E_517A_i32)
        .bind(format!("{agent}/{store}/{name}"))
        .execute(connection)
        .await
        .unwrap();
}

async fn wait_for_contender(connection: &mut PgConnection, agent: Uuid, store: &str, name: &str) {
    for _ in 0..150 {
        let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted AND classid=($1::bigint)::oid AND objid=((hashtext($2)::bigint+4294967296)%4294967296)::oid)")
            .bind(i64::from(0x0A9E_517A_i32)).bind(format!("{agent}/{store}/{name}"))
            .fetch_one(&mut *connection).await.unwrap();
        if waiting {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("native evidence write did not wait on the shared native entry lock");
}

#[tokio::test]
#[serial]
async fn parent_task_change_is_refused_atomically_and_preserved() {
    let f = Arc::new(Fixture::new("correct-accepted", 1024 * 1024).await);
    let mut connection = PgConnection::connect(&f.server.state.config.database_url)
        .await
        .unwrap();
    hold_lock(&mut connection, f.owner.id, "task", "native-task").await;
    let client = f.clone();
    let request = tokio::spawn(async move { client.attach("0").await });
    wait_for_contender(&mut connection, f.owner.id, "task", "native-task").await;
    sqlx::query("UPDATE agent_tasks SET version=version+1,state='paused' WHERE agent_id=$1 AND task_id='native-task'")
        .bind(f.owner.id).execute(&mut connection).await.unwrap();
    sqlx::query("COMMIT")
        .execute(&mut connection)
        .await
        .unwrap();
    let response = request.await.unwrap();
    assert_eq!(response.status(), 412);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["code"], "task_version_conflict");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_kv WHERE agent_id=$1")
        .bind(f.owner.id)
        .fetch_one(&f.server.db)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let state: String = sqlx::query_scalar(
        "SELECT state FROM agent_tasks WHERE agent_id=$1 AND task_id='native-task'",
    )
    .bind(f.owner.id)
    .fetch_one(&f.server.db)
    .await
    .unwrap();
    assert_eq!(state, "paused");
    assert_eq!(f.attach("0").await.status(), 200);
    drop(connection);
    Arc::try_unwrap(f).ok().unwrap().stop().await;
}

#[tokio::test]
#[serial]
async fn stale_evidence_cas_refuses_without_overwriting_a_real_competing_value() {
    let f = Arc::new(Fixture::new("correct-accepted", 1024 * 1024).await);
    let key = "nanda.task-evidence/native-task";
    let escaped = "nanda.task-evidence%2Fnative-task";
    let response = f
        .server
        .client
        .put(format!(
            "{}/api/agent-state/kv/{escaped}",
            f.server.base_url
        ))
        .bearer_auth(&f.owner.token)
        .json(&json!({"value":{"competing":"retained"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let cipher: String =
        sqlx::query_scalar("SELECT value FROM agent_kv WHERE agent_id=$1 AND key=$2")
            .bind(f.owner.id)
            .bind(key)
            .fetch_one(&f.server.db)
            .await
            .unwrap();
    let response = f
        .server
        .client
        .delete(format!(
            "{}/api/agent-state/kv/{escaped}",
            f.server.base_url
        ))
        .bearer_auth(&f.owner.token)
        .header("If-Match", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    let mut connection = PgConnection::connect(&f.server.state.config.database_url)
        .await
        .unwrap();
    hold_lock(&mut connection, f.owner.id, "kv", key).await;
    let client = f.clone();
    let request = tokio::spawn(async move { client.attach("0").await });
    wait_for_contender(&mut connection, f.owner.id, "kv", key).await;
    sqlx::query("UPDATE agent_kv SET value=$3,version=3,deleted_at=NULL,expires_at=now()+interval '1 day' WHERE agent_id=$1 AND key=$2")
        .bind(f.owner.id).bind(key).bind(cipher).execute(&mut connection).await.unwrap();
    sqlx::query("COMMIT")
        .execute(&mut connection)
        .await
        .unwrap();
    assert_eq!(request.await.unwrap().status(), 412);
    let value: Value = f
        .server
        .client
        .get(format!(
            "{}/api/agent-state/kv/{escaped}",
            f.server.base_url
        ))
        .bearer_auth(&f.owner.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(value["value"]["competing"], "retained");
    assert_eq!(value["version"], 3);
    drop(connection);
    Arc::try_unwrap(f).ok().unwrap().stop().await;
}

#[tokio::test]
#[serial]
async fn native_storage_size_limit_and_tampered_evidence_refuse_before_storage() {
    let f = Fixture::new("altered-signature", 1024 * 1024).await;
    assert_eq!(f.attach("0").await.status(), 400);
    assert_eq!(f.get().await.status(), 404);
    f.stop().await;
    let f = Fixture::new("correct-accepted", 1500).await;
    assert_eq!(f.attach("0").await.status(), 413);
    assert_eq!(f.get().await.status(), 404);
    f.stop().await;
}
