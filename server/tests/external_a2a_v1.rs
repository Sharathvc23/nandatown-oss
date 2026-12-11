//! An external A2A 1.0 peer can be registered from its card, start a task through the member
//! proxy, and return a JSON answer after the member polls the task. The peer is deliberately
//! separate from Nasiko's agent runtime and uses only the public HTTP surface.
//!
//! Requires Postgres, Redis and S3 test infrastructure:
//!   cargo test -p nasiko-server --test external_a2a_v1 -- --test-threads=1

mod common;

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::HeaderMap,
    routing::{get, post},
};
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;

const PEER_TOKEN: &str = "synthetic-peer-token";
const TASK_ID: &str = "worklist-task-1";
const CONTEXT_ID: &str = "worklist-context-1";
const WORKLIST: &str = r#"{"kind":"item_ranking_request","items":[{"id":"item-a"}]}"#;
const ANSWER: &str = r#"{"kind":"item_ranking_result","ranked_ids":["item-a"]}"#;

#[derive(Clone)]
struct SeenCall {
    body: Value,
    a2a_version: Option<String>,
    authorization: Option<String>,
}

struct Peer {
    base: String,
    calls: Mutex<Vec<SeenCall>>,
}

impl Peer {
    async fn start() -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Arc::new(Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            calls: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .route("/.well-known/agent-card.json", get(card))
            .route("/a2a", post(rpc))
            .with_state(peer.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        peer
    }

    fn calls(&self) -> Vec<SeenCall> {
        self.calls.lock().unwrap().clone()
    }
}

async fn card(State(peer): State<Arc<Peer>>) -> Json<Value> {
    Json(json!({
        "name": "Independent Worklist Agent",
        "description": "Returns a bounded synthetic worklist result",
        "version": "1.0.0",
        "supportedInterfaces": [{
            "protocolBinding": "JSONRPC",
            "protocolVersion": "1.0",
            "url": format!("{}/a2a", peer.base),
        }],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "capabilities": {"streaming": false},
        "skills": [{
            "id": "rank-items",
            "name": "Rank selected items",
            "description": "Ranks a synthetic worklist",
            "tags": ["planning"],
        }],
        "securitySchemes": {
            "peerBearer": {"httpAuthSecurityScheme": {"scheme": "bearer"}},
        },
        "securityRequirements": [{"schemes": {"peerBearer": {"list": []}}}],
    }))
}

async fn rpc(
    State(peer): State<Arc<Peer>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    peer.calls.lock().unwrap().push(SeenCall {
        body: body.clone(),
        a2a_version: header("a2a-version"),
        authorization: header("authorization"),
    });

    let result = match body["method"].as_str() {
        Some("SendMessage") => json!({"task": {
            "id": TASK_ID,
            "contextId": CONTEXT_ID,
            "status": {"state": "TASK_STATE_WORKING"},
        }}),
        Some("GetTask") => json!({
            "id": TASK_ID,
            "contextId": CONTEXT_ID,
            "status": {"state": "TASK_STATE_COMPLETED"},
            "artifacts": [{
                "artifactId": "ranking-result",
                "parts": [{"text": ANSWER}],
            }],
        }),
        other => panic!("unexpected A2A method: {other:?}"),
    };
    Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
}

async fn seed_member(server: &common::TestServer) -> String {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO users (username, email, password_hash, role) \
         VALUES ('a2a-v1-member', 'a2a-v1-member@test.local', '', 'member'::user_role) \
         RETURNING id",
    )
    .fetch_one(&server.db)
    .await
    .unwrap()
    .to_string()
}

async fn member_rpc(
    server: &common::TestServer,
    member: &str,
    agent_id: &str,
    request: Value,
) -> Value {
    let response = common::as_member(
        server
            .client
            .post(server.url(&format!("/api/agents/{agent_id}"))),
        member,
        "a2a-v1-member",
    )
    .header("A2A-Version", "1.0")
    .json(&request)
    .send()
    .await
    .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

#[tokio::test]
#[serial]
async fn an_external_a2a_v1_task_survives_the_member_proxy_and_poll() {
    let server = common::TestServer::start().await;
    let member = seed_member(&server).await;
    let peer = Peer::start().await;

    let response = common::as_member(
        server.client.post(server.url("/api/agents/external")),
        &member,
        "a2a-v1-member",
    )
    .json(&json!({"url": peer.base}))
    .send()
    .await
    .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status, 201, "{body}");
    let registered: Value = serde_json::from_str(&body).unwrap();
    let agent = &registered["data"];
    assert_eq!(agent["status"], "running");
    assert_eq!(agent["endpoint"], format!("{}/a2a", peer.base));
    assert_eq!(agent["auth"]["kind"], "bearer");
    let agent_id = agent["agent_id"].as_str().unwrap();

    let response = common::as_member(
        server
            .client
            .put(server.url(&format!("/api/agents/{agent_id}/credential"))),
        &member,
        "a2a-v1-member",
    )
    .json(&json!({"value": PEER_TOKEN}))
    .send()
    .await
    .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "{body}");

    let sent = member_rpc(
        &server,
        &member,
        agent_id,
        json!({
            "jsonrpc": "2.0",
            "id": "send-1",
            "method": "SendMessage",
            "params": {"message": {
                "messageId": "worklist-message-1",
                "contextId": CONTEXT_ID,
                "role": "ROLE_USER",
                "parts": [{"text": WORKLIST}],
            }},
        }),
    )
    .await;
    assert_eq!(sent["id"], "send-1");
    assert_eq!(sent["result"]["task"]["id"], TASK_ID);
    assert_eq!(sent["result"]["task"]["contextId"], CONTEXT_ID);
    assert_eq!(
        sent["result"]["task"]["status"]["state"],
        "TASK_STATE_WORKING"
    );

    let polled = member_rpc(
        &server,
        &member,
        agent_id,
        json!({"jsonrpc": "2.0", "id": "get-1", "method": "GetTask",
               "params": {"id": TASK_ID}}),
    )
    .await;
    assert_eq!(polled["id"], "get-1");
    assert_eq!(polled["result"]["id"], TASK_ID);
    assert_eq!(polled["result"]["contextId"], CONTEXT_ID);
    assert_eq!(polled["result"]["status"]["state"], "TASK_STATE_COMPLETED");
    let answer = polled["result"]["artifacts"][0]["parts"][0]["text"]
        .as_str()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(answer).unwrap(),
        serde_json::from_str::<Value>(ANSWER).unwrap()
    );

    let calls = peer.calls();
    assert_eq!(
        calls.len(),
        2,
        "one SendMessage and one GetTask: {calls_len}",
        calls_len = calls.len()
    );
    assert_eq!(calls[0].body["method"], "SendMessage");
    assert_eq!(
        calls[0].body["params"]["message"]["messageId"],
        "worklist-message-1"
    );
    // A strict JSON worker reads all text parts as its input. Appending a time or policy part
    // makes an otherwise valid worklist fail to parse, even though SendMessage reached the peer.
    let parts = calls[0].body["params"]["message"]["parts"]
        .as_array()
        .unwrap();
    let input: String = parts
        .iter()
        .filter_map(|part| part["text"].as_str())
        .collect();
    assert_eq!(
        serde_json::from_str::<Value>(&input).unwrap(),
        serde_json::from_str::<Value>(WORKLIST).unwrap()
    );
    assert_eq!(parts.len(), 1, "structured A2A input must remain one part");
    assert_eq!(calls[1].body["method"], "GetTask");
    assert_eq!(calls[1].body["params"]["id"], TASK_ID);
    for call in calls {
        assert_eq!(call.a2a_version.as_deref(), Some("1.0"));
        assert_eq!(
            call.authorization.as_deref(),
            Some("Bearer synthetic-peer-token")
        );
    }
    server.cleanup().await;
}
