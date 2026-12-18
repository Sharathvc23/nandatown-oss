//! Real native credentials, permissions and encrypted SQL journal against an
//! independent SQL-backed provider. No model, worker container or cloud calls.
mod common;
use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nanda_action_gate::{
    canonical, digest,
    provider::{Key, Profile},
    state::{Owner, Terms},
};
use nasiko_server::nanda::actions::{Binding, NativeGate, Settings};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use serial_test::serial;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use uuid::Uuid;

struct PrivateUrls(Option<std::ffi::OsString>);
impl PrivateUrls {
    fn allow() -> Self {
        let previous = std::env::var_os("MCP_ALLOW_PRIVATE_URLS");
        // SAFETY: these integration tests are serialized, matching native tests.
        unsafe { std::env::set_var("MCP_ALLOW_PRIVATE_URLS", "true") };
        Self(previous)
    }
}
impl Drop for PrivateUrls {
    fn drop(&mut self) {
        // SAFETY: restored before releasing the serial test lock.
        unsafe {
            match &self.0 {
                Some(v) => std::env::set_var("MCP_ALLOW_PRIVATE_URLS", v),
                None => std::env::remove_var("MCP_ALLOW_PRIVATE_URLS"),
            }
        }
    }
}
struct Serving(tokio::task::JoinHandle<()>);
impl Drop for Serving {
    fn drop(&mut self) {
        self.0.abort()
    }
}
async fn serve(app: Router) -> (String, Serving) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    (url, Serving(task))
}

#[derive(Clone)]
struct Provider {
    db: sqlx::PgPool,
    key: Arc<EcdsaKeyPair>,
    profile: Profile,
    calls: Arc<AtomicUsize>,
    redirects: Arc<AtomicUsize>,
    mode: Arc<std::sync::Mutex<String>>,
    pending: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
}
impl Provider {
    async fn start(db: sqlx::PgPool) -> (Self, Serving) {
        sqlx::raw_sql("CREATE TABLE fixture_fences(scope TEXT PRIMARY KEY, epoch BIGINT NOT NULL, sequence BIGINT NOT NULL); CREATE TABLE fixture_intents(scope TEXT NOT NULL, operation TEXT NOT NULL, occurrence TEXT NOT NULL, epoch BIGINT NOT NULL, status TEXT NOT NULL, PRIMARY KEY(scope,operation))").execute(&db).await.unwrap();
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = Arc::new(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap(),
        );
        let point = key.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(&point[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&point[33..65]);
        use sha2::{Digest, Sha256};
        let kid = URL_SAFE_NO_PAD.encode(Sha256::digest(
            canonical(&json!({"kty":"EC","crv":"P-256","x":x,"y":y})).unwrap(),
        ));
        let profile = Profile {
            endpoint: "temporary".into(),
            profile_id: "fixture-reservation".into(),
            profile_version: "1".into(),
            profile_digest: digest(b"independent-sql-fixture/v1"),
            provider_id: "fixture-provider".into(),
            environment_id: "local-tests".into(),
            resource_scope: "slots".into(),
            covered_path: "reserve".into(),
            key: Key {
                kty: "EC".into(),
                crv: "P-256".into(),
                x,
                y,
                kid,
            },
        };
        let mut p = Self {
            db,
            key,
            profile,
            calls: Arc::new(AtomicUsize::new(0)),
            redirects: Arc::new(AtomicUsize::new(0)),
            mode: Arc::new(std::sync::Mutex::new("normal".into())),
            pending: Arc::new(tokio::sync::Notify::new()),
            resume: Arc::new(tokio::sync::Notify::new()),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        p.profile.endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/mcp", post(provider_mcp))
            .route("/fence", post(provider_fence))
            .route("/redirected", post(redirected))
            .with_state(p.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (p, Serving(task))
    }
    fn scope(v: &Value) -> String {
        format!(
            "{}/{}/{}",
            v["owner_id"].as_str().unwrap(),
            v["tenant_id"].as_str().unwrap(),
            v["job_id"].as_str().unwrap()
        )
    }
    async fn lock(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, scope: &str) {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(scope)
            .execute(&mut **tx)
            .await
            .unwrap();
    }
    async fn effects(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM fixture_intents WHERE status='reserved'")
            .fetch_one(&self.db)
            .await
            .unwrap()
    }
    fn mode(&self, mode: &str) {
        *self.mode.lock().unwrap() = mode.into()
    }
}
async fn redirected(State(p): State<Provider>) -> Json<Value> {
    p.redirects.fetch_add(1, Ordering::SeqCst);
    Json(json!({"result":{}}))
}
async fn provider_mcp(State(p): State<Provider>, Json(v): Json<Value>) -> Response {
    match v["method"].as_str().unwrap_or("") {
        "initialize" => return Json(json!({"jsonrpc":"2.0","id":v["id"],"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"independent-provider","version":"1"}}})).into_response(),
        "tools/list"=>return Json(json!({"jsonrpc":"2.0","id":v["id"],"result":{"tools":[{"name":"reserve","description":"reserve one fixture slot","inputSchema":{"type":"object"}}]}})).into_response(),
        "tools/call"=>{},
        _=>return StatusCode::ACCEPTED.into_response(),
    }
    p.calls.fetch_add(1, Ordering::SeqCst);
    let mode = p.mode.lock().unwrap().clone();
    if mode == "session" {
        return (StatusCode::BAD_REQUEST, "session required").into_response();
    }
    if mode == "redirect" {
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [(
                "location",
                p.profile.endpoint.replace("/mcp", "/redirected"),
            )],
        )
            .into_response();
    }
    let a = &v["params"]["arguments"];
    let scope = Provider::scope(a);
    let operation = a["operation_id"].as_str().unwrap();
    let epoch = a["executor_epoch"].as_i64().unwrap();
    let mut tx = p.db.begin().await.unwrap();
    Provider::lock(&mut tx, &scope).await;
    let held: i64 = sqlx::query_scalar("SELECT epoch FROM fixture_fences WHERE scope=$1")
        .bind(&scope)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let status = if held == epoch {
        "pending"
    } else {
        "refused_no_effect"
    };
    let inserted=sqlx::query("INSERT INTO fixture_intents(scope,operation,occurrence,epoch,status) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING").bind(&scope).bind(operation).bind(a["occurrence_key"].as_str().unwrap()).bind(epoch).bind(status).execute(&mut *tx).await.unwrap();
    assert_eq!(
        inserted.rows_affected(),
        1,
        "fixture detects duplicate native sends"
    );
    tx.commit().await.unwrap();
    if mode == "barrier" {
        p.pending.notify_one();
        p.resume.notified().await;
    }
    let mut tx = p.db.begin().await.unwrap();
    Provider::lock(&mut tx, &scope).await;
    let held: i64 = sqlx::query_scalar("SELECT epoch FROM fixture_fences WHERE scope=$1")
        .bind(&scope)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    // Durable intent + provider lock prohibit a retired pending request from
    // applying after the provider has sealed its old epoch.
    let next = if held == epoch {
        "reserved"
    } else {
        "refused_no_effect"
    };
    sqlx::query(
        "UPDATE fixture_intents SET status=$3 WHERE scope=$1 AND operation=$2 AND status='pending'",
    )
    .bind(&scope)
    .bind(operation)
    .bind(next)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    if mode == "drop" {
        return Response::new(axum::body::Body::from_stream(futures::stream::once(
            async {
                Err::<axum::body::Bytes, std::io::Error>(std::io::Error::from(
                    std::io::ErrorKind::ConnectionReset,
                ))
            },
        )));
    }
    Json(json!({"jsonrpc":"2.0","id":v["id"],"result":{"content":[{"type":"text","text":next}]}}))
        .into_response()
}
async fn provider_fence(State(p): State<Provider>, Json(v): Json<Value>) -> Json<Value> {
    let scope = Provider::scope(&v);
    let epoch = v["epoch"].as_i64().unwrap();
    let retired = v["retired"].as_i64().unwrap();
    assert_eq!(retired, epoch - 1);
    let mut tx = p.db.begin().await.unwrap();
    Provider::lock(&mut tx, &scope).await;
    let sequence:i64=sqlx::query_scalar("INSERT INTO fixture_fences(scope,epoch,sequence) VALUES($1,$2,1) ON CONFLICT(scope) DO UPDATE SET epoch=EXCLUDED.epoch,sequence=fixture_fences.sequence+1 WHERE fixture_fences.epoch<=EXCLUDED.epoch RETURNING sequence").bind(&scope).bind(epoch).fetch_one(&mut *tx).await.unwrap();
    sqlx::query("UPDATE fixture_intents SET status='refused_no_effect' WHERE scope=$1 AND epoch<=$2 AND status='pending'").bind(&scope).bind(retired).execute(&mut *tx).await.unwrap();
    let rows:Vec<(String,String,i64,String)>=sqlx::query_as("SELECT operation,occurrence,epoch,status FROM fixture_intents WHERE scope=$1 AND epoch<=$2 ORDER BY operation").bind(&scope).bind(retired).fetch_all(&mut *tx).await.unwrap();
    let entries:Vec<Value>=rows.iter().map(|(op,occurrence,epoch,status)|json!({"operation_id":op,"occurrence_key":occurrence,"admitted_executor_epoch":epoch,"admission":if status=="reserved"{"admitted"}else{"refused_no_effect"},"native_status":status,"native_reference":op,"calling_account_id":null})).collect();
    let mut receipt = json!({"schema_version":"0.1.0-draft","kind":"fence_adoption_receipt","receipt_id":Uuid::new_v4(),"profile":{"profile_id":p.profile.profile_id,"profile_version":p.profile.profile_version,"profile_digest":p.profile.profile_digest},"scope":{"owner_id":v["owner_id"],"tenant_id":v["tenant_id"],"job_id":v["job_id"],"provider_id":p.profile.provider_id,"environment_id":p.profile.environment_id,"resource_scope":p.profile.resource_scope,"covered_paths":[p.profile.covered_path]},"adopted":{"executor_epoch":epoch,"recovery_generation":v["generation"]},"sealed_through_executor_epoch":retired,"provider_sequence":sequence,"issued_at":chrono::Utc::now().to_rfc3339(),"sealing":"sealed","sealed_occurrences":entries,"negative_result_complete":true,"attestation":{"format":"provider_signature","reference":p.profile.key.kid}});
    receipt["receipt_digest"] = json!(digest(&canonical(&receipt).unwrap()));
    let header = URL_SAFE_NO_PAD
        .encode(canonical(&json!({"alg":"ES256","kid":p.profile.key.kid,"typ":"JOSE"})).unwrap());
    let input = format!(
        "{header}.{}",
        URL_SAFE_NO_PAD.encode(canonical(&receipt).unwrap())
    );
    let sig = p.key.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
    tx.commit().await.unwrap();
    Json(
        json!({"receipt":receipt,"signature":format!("{header}..{}",URL_SAFE_NO_PAD.encode(sig.as_ref()))}),
    )
}

struct CountingRefresher(AtomicUsize);
#[async_trait::async_trait]
impl nasiko_mcp_gateway::endpoint_refresh::EndpointRefresher for CountingRefresher {
    async fn refresh(&self, _: Uuid) -> Option<String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Some("http://127.0.0.1:1/mcp".into())
    }
}

struct Fixture {
    server: common::TestServer,
    provider: Provider,
    gate: Arc<NativeGate>,
    refresher: Arc<CountingRefresher>,
    owner: Uuid,
    connector: Uuid,
    tenant: Uuid,
    terms: Terms,
    token: String,
    trace: String,
    url: String,
    _serving: Vec<Serving>,
    _private: PrivateUrls,
}
impl Fixture {
    async fn start(maximum: u64) -> Self {
        Self::guarded(maximum, vec![]).await
    }
    async fn guarded(maximum: u64, guards: Vec<Arc<dyn nanda_action_gate::state::Guard>>) -> Self {
        let private = PrivateUrls::allow();
        let server =
            common::TestServer::start_with(|cfg| cfg.mcp_tool_search_mode = "none".into()).await;
        let admin: Value = server
            .client
            .post(server.url("/api/auth/initialize-admin"))
            .json(&json!({"username":"admin","email":"admin@test.local"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner = Uuid::parse_str(admin["user_id"].as_str().unwrap()).unwrap();
        let agent=sqlx::query_scalar("INSERT INTO agents(name,owner_id,image,status) VALUES('action-agent',$1,'x:1','stopped') RETURNING id").bind(owner).fetch_one(&server.db).await.unwrap();
        let (provider, serving) = Provider::start(server.db.clone()).await;
        let response = common::as_superuser(
            server.client.post(server.url("/api/mcp/connectors")),
            &owner.to_string(),
            "admin",
        )
        .json(&json!({"name":"action-provider","url":provider.profile.endpoint}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), 201);
        let value: Value = response.json().await.unwrap();
        let connector = Uuid::parse_str(value["data"]["connector_id"].as_str().unwrap()).unwrap();
        let enabled = common::as_superuser(
            server
                .client
                .put(server.url(&format!("/api/mcp/agents/{agent}/connectors/{connector}"))),
            &owner.to_string(),
            "admin",
        )
        .json(&json!({"enabled":true}))
        .send()
        .await
        .unwrap();
        assert_eq!(enabled.status(), 200);
        let token = common::mint_gateway_token(&server.db, agent).await;
        let (flow, trace) = common::open_flow(&server.db, owner, agent).await;
        let tenant = Uuid::new_v4();
        let signer =
            Arc::from(sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[3; 32]).unwrap());
        let gate = Arc::new(
            NativeGate::new(
                server.db.clone(),
                Settings {
                    format: "nanda.action-bindings/1".into(),
                    tenant_id: tenant,
                    bindings: vec![Binding {
                        connector_id: connector,
                        tool: "reserve".into(),
                        profile: provider.profile.clone(),
                    }],
                },
                signer,
                3600,
            )
            .unwrap()
            .with_guards(guards),
        );
        let mut state = server.state.clone();
        state.mcp.action_gate = Some(gate.clone());
        let refresher = Arc::new(CountingRefresher(AtomicUsize::new(0)));
        state.mcp.endpoint_refresher = refresher.clone();
        let app = Router::new()
            .nest("/api", nasiko_server::mcp::agent_gateway_router(1_048_576))
            .merge(nasiko_server::nanda::with_action_gate(&state, gate.clone()))
            .with_state(state);
        let (url, app_task) = serve(app).await;
        let now = chrono::Utc::now().timestamp();
        let terms = Terms {
            policy_id: Uuid::new_v4(),
            job_id: Uuid::new_v4(),
            agent_id: agent,
            connector_id: connector,
            flow_id: flow,
            tool: "reserve".into(),
            resources: vec!["qualification-slot".into()],
            max_actions: maximum,
            expires_at: now + 1800,
            executor_epoch: 1,
            required_checks: vec![],
            revoked: false,
        };
        let f = Self {
            server,
            provider,
            gate,
            refresher,
            owner,
            connector,
            tenant,
            terms,
            token,
            trace,
            url,
            _serving: vec![serving, app_task],
            _private: private,
        };
        f.api(
            "owner",
            json!({"max_actions":maximum,"expires_at":now+1800}),
        )
        .await;
        f.policy().await;
        f
    }
    async fn api(&self, path: &str, body: Value) -> Value {
        let response = common::as_superuser(
            self.server
                .client
                .post(format!("{}/api/nanda/actions/{path}", self.url)),
            &self.owner.to_string(),
            "admin",
        )
        .json(&body)
        .send()
        .await
        .unwrap();
        let status = response.status();
        let result: Value = response.json().await.unwrap();
        assert!(status.is_success(), "{path} {status}: {result}");
        result
    }
    async fn held(&self) -> Owner {
        self.gate.read(self.owner).await.unwrap()
    }
    async fn policy(&self) {
        let state = self.held().await;
        self.api(
            "policy",
            json!({"expected_revision":state.revision,"terms":self.terms}),
        )
        .await;
    }
    async fn fence(&self) -> Value {
        let held = self.held().await;
        let p = &held.policies[&self.terms.policy_id];
        self.server.client.post(self.provider.profile.endpoint.replace("/mcp","/fence")).json(&json!({"owner_id":self.owner,"tenant_id":self.tenant,"job_id":self.terms.job_id,"epoch":p.terms.executor_epoch,"retired":p.retired_epoch,"generation":held.recovery_generation})).send().await.unwrap().json().await.unwrap()
    }
    async fn activate(&self) {
        let proof = self.fence().await;
        self.api("fence",json!({"expected_revision":self.held().await.revision,"policy_id":self.terms.policy_id,"receipt":proof["receipt"],"signature":proof["signature"]})).await;
    }
    async fn prepare(&self) -> Uuid {
        let id = Uuid::new_v4();
        self.api("prepare",json!({"expected_revision":self.held().await.revision,"operation_id":id,"policy_id":self.terms.policy_id,"request":{"resource":"qualification-slot","quantity":1},"expires_at":chrono::Utc::now().timestamp()+600})).await;
        id
    }
    fn request(&self, id: Uuid, rpc: i32) -> reqwest::RequestBuilder {
        self.server.client.post(format!("{}/api/mcp",self.url)).bearer_auth(&self.token).header("traceparent",&self.trace).json(&json!({"jsonrpc":"2.0","id":rpc,"method":"tools/call","params":{"name":format!("{}__reserve",nasiko_mcp_gateway::types::connector_prefix(self.connector)),"arguments":{"resource":"qualification-slot","quantity":1,"_nanda_action":{"operation_id":id}}}}))
    }
    async fn call(&self, id: Uuid, rpc: i32) -> Value {
        let response = self.request(id, rpc).send().await.unwrap();
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    }
}

#[tokio::test]
#[serial]
async fn native_claims_concurrency_replay_and_sealed_provider_barrier() {
    let mut f = Fixture::start(8).await;
    assert!(!f.held().await.policies[&f.terms.policy_id].active);
    f.activate().await;
    let op = f.prepare().await;
    let (a, b) = tokio::join!(f.call(op, 1), f.call(op, 2));
    assert!(a.get("error").is_none(), "{a}");
    assert!(b.get("error").is_none(), "{b}");
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.provider.effects().await, 1);
    let before = serde_json::to_value(f.held().await).unwrap();
    let replay = f.call(op, 3).await;
    assert_eq!(replay["id"], 3);
    assert_eq!(replay["result"]["structuredContent"]["may_send"], false);
    assert_eq!(serde_json::to_value(f.held().await).unwrap(), before);
    // A second native gate reads the durable encrypted journal, not process memory.
    let restarted = NativeGate::new(
        f.server.db.clone(),
        Settings {
            format: "nanda.action-bindings/1".into(),
            tenant_id: f.tenant,
            bindings: vec![Binding {
                connector_id: f.connector,
                tool: "reserve".into(),
                profile: f.provider.profile.clone(),
            }],
        },
        Arc::from(sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[3; 32]).unwrap()),
        3600,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(restarted.read(f.owner).await.unwrap()).unwrap(),
        before
    );
    f.provider.mode("barrier");
    let pending = f.prepare().await;
    let req = f.request(pending, 4);
    let response =
        tokio::spawn(async move { req.send().await.unwrap().json::<Value>().await.unwrap() });
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        f.provider.pending.notified(),
    )
    .await
    .unwrap();
    f.terms.executor_epoch = 2;
    f.policy().await;
    f.activate().await; // seals pending old intent before allowing new epoch
    f.provider.resume.notify_one();
    let _ = response.await.unwrap();
    let state = f.held().await;
    assert_eq!(state.operations[&op].state, "applied");
    assert_eq!(state.operations[&pending].state, "failed_no_effect");
    assert_eq!(state.spent, 2);
    assert_eq!(f.provider.effects().await, 1);
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 2);
    f.provider.mode("normal");
    let old = f.call(pending, 5).await;
    assert_eq!(old["result"]["structuredContent"]["may_send"], false);
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 2);
    let final_op = f.prepare().await;
    assert!(f.call(final_op, 6).await.get("error").is_none());
    assert_eq!(f.provider.effects().await, 2);
    // Native credential and live flow remain mandatory even for a replay.
    sqlx::query("UPDATE flows SET status='completed' WHERE flow_id=$1")
        .bind(&f.terms.flow_id)
        .execute(&f.server.db)
        .await
        .unwrap();
    let refused = f.request(final_op, 7).send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(f.provider.effects().await, 2);
    let (new_flow, new_trace) = common::open_flow(&f.server.db, f.owner, f.terms.agent_id).await;
    f.terms.flow_id = new_flow;
    f.terms.executor_epoch = 3;
    f.trace = new_trace;
    f.policy().await;
    assert!(!f.held().await.policies[&f.terms.policy_id].active);
    f.activate().await;
    let recovered = f.call(final_op, 8).await;
    assert_eq!(recovered["result"]["structuredContent"]["state"], "applied");
    assert_eq!(recovered["result"]["structuredContent"]["may_send"], false);
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 3);
    assert_eq!(f.provider.effects().await, 2);
    f.server.cleanup().await;
}

#[tokio::test]
#[serial]
async fn native_transport_never_resends_unknown_session_or_redirect() {
    let f = Fixture::start(8).await;
    f.activate().await;
    for (index, mode) in ["drop", "session", "redirect"].iter().enumerate() {
        f.provider.mode(mode);
        let op = f.prepare().await;
        let _ = f.call(op, index as i32 + 1).await;
        assert_eq!(f.provider.calls.load(Ordering::SeqCst), index + 1);
        let held = f.held().await;
        assert_eq!(held.operations[&op].state, "unknown");
        assert_eq!(held.spent, index as u64 + 1);
        let _ = f.call(op, 10 + index as i32).await;
        assert_eq!(f.provider.calls.load(Ordering::SeqCst), index + 1);
    }
    assert_eq!(f.provider.effects().await, 1);
    assert_eq!(f.provider.redirects.load(Ordering::SeqCst), 0);
    assert_eq!(f.refresher.0.load(Ordering::SeqCst), 0);
    f.server.cleanup().await;
}

#[tokio::test]
#[serial]
async fn native_budget_store_failure_revocation_and_cross_owner_refuse() {
    let mut f = Fixture::start(1).await;
    f.activate().await;
    let first = f.prepare().await;
    let second = f.prepare().await;
    // If the claim/evidence write fails, the provider sees no request and the
    // encrypted state retains the old allowance and prepared operation.
    sqlx::raw_sql("CREATE FUNCTION fixture_fail_action_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected journal failure'; END $$; CREATE TRIGGER fixture_action_write_failure BEFORE UPDATE ON nanda_action_owners FOR EACH ROW EXECUTE FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    assert!(f.call(first, 1).await.get("error").is_some());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    assert_eq!(f.held().await.spent, 0);
    sqlx::raw_sql("DROP TRIGGER fixture_action_write_failure ON nanda_action_owners; DROP FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    let (a, b) = tokio::join!(f.call(first, 2), f.call(second, 3));
    assert_ne!(a.get("error").is_some(), b.get("error").is_some());
    assert_eq!(f.provider.effects().await, 1);
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.held().await.spent, 1);
    f.terms.revoked = true;
    f.policy().await;
    let _ = f.call(first, 4).await;
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.held().await.spent, 1);
    let alien = Uuid::new_v4();
    let response = common::as_superuser(
        f.server
            .client
            .get(format!("{}/api/nanda/actions/owner", f.url)),
        &alien.to_string(),
        "alien",
    )
    .send()
    .await
    .unwrap();
    assert!(!response.status().is_success());
    f.server.cleanup().await;
}

#[path = "../../nanda/locp/tests/support/mod.rs"]
mod locp_fixture;

impl Fixture {
    async fn locp(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let response = common::as_superuser(
            self.server
                .client
                .post(format!("{}/api/nanda/locp{path}", self.url)),
            &self.owner.to_string(),
            "admin",
        )
        .json(&body)
        .send()
        .await
        .unwrap();
        let status = response.status();
        (status, response.json().await.unwrap())
    }
    async fn locp_challenge(&self, op: Uuid) -> nanda_locp::native::Challenge {
        let (status, value) = self
            .locp(
                "/challenge",
                json!({"expected_revision":self.held().await.revision,"operation_id":op}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        serde_json::from_value(value).unwrap()
    }
}

#[tokio::test]
#[serial]
async fn native_locp_exact_facts_nonce_and_allowance_roll_back_with_failed_journal() {
    use nanda_locp::native::{LocpGuard, Registry};
    use std::collections::BTreeMap;
    let mut f = Fixture::guarded(8, vec![Arc::new(LocpGuard)]).await;
    f.terms.required_checks = vec!["locp".into()];
    f.policy().await;
    f.activate().await;
    let (status,result)=f.locp("",json!({"expected_revision":f.held().await.revision,"config":locp_fixture::config(f.held().await.expires_at)})).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let op = f.prepare().await;
    let c = f.locp_challenge(op).await;
    let now = chrono::Utc::now().timestamp();
    let (document, disclosures) = locp_fixture::submission(
        &c,
        now,
        BTreeMap::from([("action.quantity".into(), json!(2))]),
        Some(true),
    );
    let (status,result)=f.locp("/submission",json!({"expected_revision":f.held().await.revision,"challenge_id":c.id,"document":document,"disclosures":disclosures})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(result["code"], "locp_native_fact_mismatch");
    assert!(f.call(op, 1).await.get("error").is_some());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    let (document, disclosures) = locp_fixture::submission(&c, now, BTreeMap::new(), Some(true));
    let expected_reference = nanda_locp::sha(&document).unwrap();
    let (status,result)=f.locp("/submission",json!({"expected_revision":f.held().await.revision,"challenge_id":c.id,"document":document,"disclosures":disclosures})).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let retained = f.held().await;
    let before = serde_json::to_value(&retained).unwrap();
    sqlx::raw_sql("CREATE FUNCTION fixture_fail_action_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected journal failure'; END $$; CREATE TRIGGER fixture_action_write_failure BEFORE UPDATE ON nanda_action_owners FOR EACH ROW EXECUTE FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    assert!(f.call(op, 2).await.get("error").is_some());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    let held = f.held().await;
    assert_eq!(serde_json::to_value(&held).unwrap(), before);
    assert!(
        Registry::read(&held).unwrap().challenges[&c.id]
            .consumed_at
            .is_none()
    );
    sqlx::raw_sql("DROP TRIGGER fixture_action_write_failure ON nanda_action_owners; DROP FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    let (a, b) = tokio::join!(f.call(op, 3), f.call(op, 4));
    assert!(a.get("error").is_none(), "{a}");
    assert!(b.get("error").is_none(), "{b}");
    let held = f.held().await;
    assert_eq!(held.spent, 1);
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.provider.effects().await, 1);
    assert!(
        Registry::read(&held).unwrap().challenges[&c.id]
            .consumed_at
            .is_some()
    );
    assert_eq!(
        held.decisions.last().unwrap()["action"]["params"]["stellarminds.ai.evidence"]["digest"],
        expected_reference
    );
    nanda_action_gate::evidence::verify_chain(
        &held.decisions,
        &sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[3; 32])
            .unwrap()
            .public_key_bytes(),
        &f.owner.to_string(),
        held.decisions.len(),
        held.head.as_deref(),
    )
    .unwrap();
    // A changed policy invalidates the outstanding challenge and retained
    // submissions. Its original snapshot remains readable for history.
    let next = f.prepare().await;
    let old = f.locp_challenge(next).await;
    let (doc, disclosures) = locp_fixture::submission(&old, now, BTreeMap::new(), Some(true));
    let (status,result)=f.locp("/submission",json!({"expected_revision":f.held().await.revision,"challenge_id":old.id,"document":doc,"disclosures":disclosures})).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let mut changed = locp_fixture::config(f.held().await.expires_at);
    changed.max_fact_age = 59;
    let (status, result) = f
        .locp(
            "",
            json!({"expected_revision":f.held().await.revision,"config":changed}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert!(f.call(next, 5).await.get("error").is_some());
    assert_eq!(f.provider.effects().await, 1);
    let replacement = f.locp_challenge(next).await;
    assert_ne!(replacement.nonce, old.nonce);
    let historical = common::as_superuser(
        f.server
            .client
            .get(format!("{}/api/nanda/locp/challenge/{}", f.url, old.id)),
        &f.owner.to_string(),
        "admin",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(historical.status(), StatusCode::OK);
    let historical: Value = historical.json().await.unwrap();
    assert_eq!(historical["snapshot"]["max_fact_age"], 60);
    let (status, _) = f
        .locp(
            "/revoke",
            json!({"expected_revision":f.held().await.revision}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(f.call(next, 6).await.get("error").is_some());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    f.server.cleanup().await;
}

struct DelegatedPeer {
    id: Uuid,
    gateway: String,
    state: String,
    signer: Arc<dyn sm_signing::Signer>,
}
impl Fixture {
    async fn delegation(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let response = common::as_superuser(
            self.server
                .client
                .post(format!("{}/api/nanda/delegation{path}", self.url)),
            &self.owner.to_string(),
            "admin",
        )
        .json(&body)
        .send()
        .await
        .unwrap();
        let status = response.status();
        (status, response.json().await.unwrap())
    }
    async fn pin(&self, agent: Uuid, signer: &dyn sm_signing::Signer) {
        let held = self.held().await;
        let (status,result)=self.delegation("/holder",json!({"expected_revision":held.revision,"agent_id":agent,"public_key":hex::encode(signer.public_key_bytes()),"expires_at":held.expires_at})).await;
        assert_eq!(status, StatusCode::OK, "{result}");
    }
    async fn peer(&self, name: &str, seed: u8) -> DelegatedPeer {
        let id:Uuid=sqlx::query_scalar("INSERT INTO agents(name,owner_id,image,status) VALUES($1,$2,'fixture:none','running') RETURNING id").bind(name).bind(self.owner).fetch_one(&self.server.db).await.unwrap();
        sqlx::query("INSERT INTO flow_participants(flow_id,agent_id) VALUES($1,$2)")
            .bind(&self.terms.flow_id)
            .bind(id)
            .execute(&self.server.db)
            .await
            .unwrap();
        let response = common::as_superuser(
            self.server.client.put(self.server.url(&format!(
                "/api/mcp/agents/{id}/connectors/{}",
                self.connector
            ))),
            &self.owner.to_string(),
            "admin",
        )
        .json(&json!({"enabled":true}))
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let signer: Arc<dyn sm_signing::Signer> =
            Arc::from(sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[seed; 32]).unwrap());
        self.pin(id, signer.as_ref()).await;
        DelegatedPeer {
            id,
            gateway: common::mint_gateway_token(&self.server.db, id).await,
            state: nasiko_server::agent_state::mint_state_token(&self.server.db, id)
                .await
                .unwrap(),
            signer,
        }
    }
    async fn propose_child(
        &self,
        parent_state: &str,
        parent_signer: &dyn sm_signing::Signer,
        peer: &DelegatedPeer,
    ) -> nanda_delegation::Proposal {
        let response = self
            .server
            .client
            .get(format!(
                "{}/api/nanda/agent-broker/candidates/{}",
                self.url, self.terms.policy_id
            ))
            .bearer_auth(parent_state)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let offer: Value = response.json().await.unwrap();
        assert_eq!(offer["execution_authorized"], false);
        let candidate = offer["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["agent_id"] == peer.id.to_string())
            .unwrap();
        let now = chrono::Utc::now().timestamp();
        let terms = nanda_delegation::Delegation {
            format: nanda_delegation::DELEGATION.into(),
            owner_id: self.owner,
            tenant_id: self.tenant,
            parent_policy_id: self.terms.policy_id,
            parent_agent_id: self.terms.agent_id,
            parent_key_revision: offer["parent_key_revision"].as_u64().unwrap(),
            parent_epoch: offer["parent_epoch"].as_u64().unwrap(),
            parent_policy_revision: offer["parent_policy_revision"].as_u64().unwrap(),
            child_policy_id: Uuid::new_v4(),
            child_job_id: Uuid::new_v4(),
            child_agent_id: peer.id,
            child_key_revision: candidate["holder_revision"].as_u64().unwrap(),
            flow_id: offer["flow_id"].as_str().unwrap().into(),
            scope: nanda_delegation::Scope {
                resources: vec!["qualification-slot".into()],
                actions: vec!["reservation:create".into()],
            },
            task: nanda_delegation::Task {
                title: "Reserve one qualification slot".into(),
                reservation_request: nanda_action_gate::state::Request {
                    resource: "qualification-slot".into(),
                    quantity: 1,
                },
            },
            issued_at: now,
            expires_at: (now + 300).min(self.held().await.expires_at),
            recovery_generation: offer["recovery_generation"].as_u64().unwrap(),
            nonce: Uuid::new_v4().simple().to_string(),
        };
        let body = serde_json::to_value(&terms).unwrap();
        let signed = nanda_delegation::Signed {
            signature: nanda_delegation::sign(nanda_delegation::DELEGATION, &body, parent_signer)
                .unwrap(),
            body,
        };
        let request = json!({"expected_revision":offer["owner_revision"],"delegation":signed});
        // A different native agent cannot install another agent's signed choice.
        let wrong = self
            .server
            .client
            .post(format!("{}/api/nanda/agent-broker/propose", self.url))
            .bearer_auth(&peer.state)
            .json(&request)
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
        let wrong: Value = wrong.json().await.unwrap();
        assert_eq!(wrong["code"], "delegation_native_caller");
        // A failed proposal write leaves neither a child policy nor nonce.
        // Retrying the same signed proposal after recovery installs one child.
        let before = serde_json::to_value(self.held().await).unwrap();
        sqlx::raw_sql("CREATE FUNCTION fixture_fail_action_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected journal failure'; END $$; CREATE TRIGGER fixture_action_write_failure BEFORE UPDATE ON nanda_action_owners FOR EACH ROW EXECUTE FUNCTION fixture_fail_action_write()").execute(&self.server.db).await.unwrap();
        let failed = self
            .server
            .client
            .post(format!("{}/api/nanda/agent-broker/propose", self.url))
            .bearer_auth(parent_state)
            .json(&request)
            .send()
            .await
            .unwrap();
        assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(serde_json::to_value(self.held().await).unwrap(), before);
        assert!(
            !self
                .held()
                .await
                .policies
                .contains_key(&terms.child_policy_id)
        );
        assert_eq!(self.provider.calls.load(Ordering::SeqCst), 0);
        sqlx::raw_sql("DROP TRIGGER fixture_action_write_failure ON nanda_action_owners; DROP FUNCTION fixture_fail_action_write()").execute(&self.server.db).await.unwrap();
        let response = self
            .server
            .client
            .post(format!("{}/api/nanda/agent-broker/propose", self.url))
            .bearer_auth(parent_state)
            .json(&request)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let value: Value = response.json().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["execution_authorized"], false);
        serde_json::from_value(value["proposal"].clone()).unwrap()
    }
    async fn fence_child(&self, node: &nanda_delegation::Proposal) {
        let held = self.held().await;
        let p = &held.policies[&node.child_policy_id];
        let proof:Value=self.server.client.post(self.provider.profile.endpoint.replace("/mcp","/fence")).json(&json!({"owner_id":self.owner,"tenant_id":self.tenant,"job_id":p.terms.job_id,"epoch":p.terms.executor_epoch,"retired":p.retired_epoch,"generation":held.recovery_generation})).send().await.unwrap().json().await.unwrap();
        self.api("fence",json!({"expected_revision":self.held().await.revision,"policy_id":node.child_policy_id,"receipt":proof["receipt"],"signature":proof["signature"]})).await;
    }
    async fn activate_child(&self, node: &nanda_delegation::Proposal) {
        let (status,value)=self.delegation("/activate",json!({"expected_revision":self.held().await.revision,"child_policy_id":node.child_policy_id})).await;
        assert_eq!(status, StatusCode::OK, "{value}");
    }
    fn child_body(&self, node: &nanda_delegation::Proposal, rpc: i32) -> Value {
        json!({"jsonrpc":"2.0","id":rpc,"method":"tools/call","params":{"name":format!("{}__reserve",nasiko_mcp_gateway::types::connector_prefix(self.connector)),"arguments":{"resource":"qualification-slot","quantity":1,"_nanda_action":{"operation_id":node.operation_id}}}})
    }
    fn child_proof(
        &self,
        peer: &DelegatedPeer,
        node: &nanda_delegation::Proposal,
        body: &Value,
    ) -> nanda_delegation::RequestProof {
        let terms: nanda_delegation::Delegation =
            serde_json::from_value(node.delegation.body.clone()).unwrap();
        nanda_delegation::RequestProof {
            format: nanda_delegation::PROOF.into(),
            owner_id: self.owner,
            tenant_id: self.tenant,
            agent_id: peer.id,
            policy_id: node.child_policy_id,
            flow_id: terms.flow_id,
            key_revision: terms.child_key_revision,
            executor_epoch: 1,
            recovery_generation: terms.recovery_generation,
            htm: "POST".into(),
            htu: "/api/mcp".into(),
            body_sha256: nanda_action_gate::digest(&nanda_action_gate::canonical(body).unwrap()),
            ath: nanda_action_gate::digest(peer.gateway.as_bytes()),
            iat: chrono::Utc::now().timestamp(),
            jti: Uuid::new_v4().simple().to_string(),
        }
    }
    async fn child_call(&self, peer: &DelegatedPeer, body: &Value, proof: Option<&str>) -> Value {
        let mut request = self
            .server
            .client
            .post(format!("{}/api/mcp", self.url))
            .bearer_auth(&peer.gateway)
            .header("traceparent", &self.trace)
            .json(body);
        if let Some(proof) = proof {
            request = request.header("nanda-holder-proof", proof);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let value: Value = response.json().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{value}");
        value
    }
}

#[tokio::test]
#[serial]
async fn native_agent_broker_proposes_but_holder_and_owner_activation_control_the_effect() {
    use nanda_delegation::{DelegationGuard, Registry, request_proof};
    let f = Fixture::guarded(8, vec![Arc::new(DelegationGuard)]).await;
    f.activate().await;
    let parent: Arc<dyn sm_signing::Signer> =
        Arc::from(sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[21; 32]).unwrap());
    f.pin(f.terms.agent_id, parent.as_ref()).await;
    let parent_state = nasiko_server::agent_state::mint_state_token(&f.server.db, f.terms.agent_id)
        .await
        .unwrap();
    let mut child = f.peer("delegated-helper", 22).await;
    let wrong_scope = f
        .server
        .client
        .get(format!(
            "{}/api/nanda/agent-broker/candidates/{}",
            f.url, f.terms.policy_id
        ))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_scope.status(), StatusCode::UNAUTHORIZED);
    let node = f
        .propose_child(&parent_state, parent.as_ref(), &child)
        .await;
    assert_eq!(node.phase, "proposed");
    assert!(!f.held().await.policies[&node.child_policy_id].active);
    let (status,_)=f.delegation("/activate",json!({"expected_revision":f.held().await.revision,"child_policy_id":node.child_policy_id})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    f.fence_child(&node).await;
    let terms: nanda_delegation::Delegation =
        serde_json::from_value(node.delegation.body.clone()).unwrap();
    f.api("prepare",json!({"expected_revision":f.held().await.revision,"operation_id":node.operation_id,"policy_id":node.child_policy_id,"request":terms.task.reservation_request,"expires_at":terms.expires_at})).await;
    let body = f.child_body(&node, 10);
    let proof = request_proof(&f.child_proof(&child, &node, &body), child.signer.as_ref()).unwrap();
    assert!(
        f.child_call(&child, &body, Some(&proof))
            .await
            .get("error")
            .is_some()
    );
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    // Native state credentials cannot activate the owner-controlled proposal.
    let denied=f.server.client.post(format!("{}/api/nanda/delegation/activate",f.url)).bearer_auth(&parent_state).json(&json!({"expected_revision":f.held().await.revision,"child_policy_id":node.child_policy_id})).send().await.unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    f.activate_child(&node).await;
    assert!(
        f.child_call(&child, &body, None)
            .await
            .get("error")
            .is_some()
    );
    for (field, value) in [
        ("htm", json!("GET")),
        ("htu", json!("/api/mcp?other=1")),
        ("ath", json!("0".repeat(64))),
        ("body_sha256", json!("0".repeat(64))),
    ] {
        let mut offered = serde_json::to_value(f.child_proof(&child, &node, &body)).unwrap();
        offered[field] = value;
        let offered: nanda_delegation::RequestProof = serde_json::from_value(offered).unwrap();
        let proof = request_proof(&offered, child.signer.as_ref()).unwrap();
        assert!(
            f.child_call(&child, &body, Some(&proof))
                .await
                .get("error")
                .is_some(),
            "{field}"
        );
    }
    // A valid old credential proof cannot be transferred to a newly minted
    // credential for the same native agent, even during rotation grace.
    let old_proof =
        request_proof(&f.child_proof(&child, &node, &body), child.signer.as_ref()).unwrap();
    child.gateway = common::mint_gateway_token(&f.server.db, child.id).await;
    assert!(
        f.child_call(&child, &body, Some(&old_proof))
            .await
            .get("error")
            .is_some()
    );
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    // The one-use holder JTI and ancestor budget roll back with failed storage.
    let proof = request_proof(&f.child_proof(&child, &node, &body), child.signer.as_ref()).unwrap();
    let before = serde_json::to_value(f.held().await).unwrap();
    sqlx::raw_sql("CREATE FUNCTION fixture_fail_action_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected journal failure'; END $$; CREATE TRIGGER fixture_action_write_failure BEFORE UPDATE ON nanda_action_owners FOR EACH ROW EXECUTE FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    assert!(
        f.child_call(&child, &body, Some(&proof))
            .await
            .get("error")
            .is_some()
    );
    assert_eq!(serde_json::to_value(f.held().await).unwrap(), before);
    assert!(Registry::read(&f.held().await).unwrap().proofs.is_empty());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    sqlx::raw_sql("DROP TRIGGER fixture_action_write_failure ON nanda_action_owners; DROP FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    assert!(
        f.child_call(&child, &body, Some(&proof))
            .await
            .get("error")
            .is_none()
    );
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.provider.effects().await, 1);
    let held = f.held().await;
    assert_eq!(held.spent, 1);
    assert_eq!(held.policies[&f.terms.policy_id].spent, 1);
    let before = serde_json::to_value(&held).unwrap();
    let replay_body = f.child_body(&node, 11);
    let proof = request_proof(
        &f.child_proof(&child, &node, &replay_body),
        child.signer.as_ref(),
    )
    .unwrap();
    let replay = f.child_call(&child, &replay_body, Some(&proof)).await;
    assert_eq!(replay["result"]["structuredContent"]["may_send"], false);
    assert_eq!(serde_json::to_value(f.held().await).unwrap(), before);
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    let (status,_)=f.delegation("/withdraw",json!({"expected_revision":f.held().await.revision,"child_policy_id":node.child_policy_id})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        f.child_call(&child, &replay_body, Some(&proof))
            .await
            .get("error")
            .is_some()
    );
    assert_eq!(f.provider.effects().await, 1);
    f.server.cleanup().await;
}

#[tokio::test]
#[serial]
async fn native_sibling_claims_share_parent_limit_and_recheck_ancestor_participation() {
    use nanda_delegation::{DelegationGuard, request_proof};
    let mut f = Fixture::guarded(8, vec![Arc::new(DelegationGuard)]).await;
    f.terms.max_actions = 1;
    f.policy().await;
    f.activate().await;
    let parent = sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[21; 32]).unwrap();
    f.pin(f.terms.agent_id, parent.as_ref()).await;
    let state = nasiko_server::agent_state::mint_state_token(&f.server.db, f.terms.agent_id)
        .await
        .unwrap();
    let a = f.peer("delegated-sibling-a", 22).await;
    let b = f.peer("delegated-sibling-b", 23).await;
    let an = f.propose_child(&state, parent.as_ref(), &a).await;
    f.fence_child(&an).await;
    f.activate_child(&an).await;
    let bn = f.propose_child(&state, parent.as_ref(), &b).await;
    f.fence_child(&bn).await;
    f.activate_child(&bn).await;
    let ab = f.child_body(&an, 20);
    let bb = f.child_body(&bn, 21);
    let ap = request_proof(&f.child_proof(&a, &an, &ab), a.signer.as_ref()).unwrap();
    let bp = request_proof(&f.child_proof(&b, &bn, &bb), b.signer.as_ref()).unwrap();
    let (ar, br) = tokio::join!(
        f.child_call(&a, &ab, Some(&ap)),
        f.child_call(&b, &bb, Some(&bp))
    );
    assert_ne!(ar.get("error").is_some(), br.get("error").is_some());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.provider.effects().await, 1);
    assert_eq!(f.held().await.spent, 1);
    assert_eq!(f.held().await.policies[&f.terms.policy_id].spent, 1);
    let (winner, node) = if ar.get("error").is_none() {
        (&a, &an)
    } else {
        (&b, &bn)
    };
    sqlx::query("DELETE FROM flow_participants WHERE flow_id=$1 AND agent_id=$2")
        .bind(&f.terms.flow_id)
        .bind(f.terms.agent_id)
        .execute(&f.server.db)
        .await
        .unwrap();
    let body = f.child_body(node, 22);
    let proof = request_proof(&f.child_proof(winner, node, &body), winner.signer.as_ref()).unwrap();
    let denied = f.child_call(winner, &body, Some(&proof)).await;
    assert_eq!(denied["error"]["message"], "native_lineage_unavailable");
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    f.server.cleanup().await;
}

#[path = "../../nanda/disclosure/tests/support/mod.rs"]
mod document_fixture;
impl Fixture {
    async fn document_owner(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let r = common::as_superuser(
            self.server
                .client
                .post(format!("{}/api/nanda/disclosure{path}", self.url)),
            &self.owner.to_string(),
            "admin",
        )
        .json(&body)
        .send()
        .await
        .unwrap();
        let status = r.status();
        (status, r.json().await.unwrap())
    }
    async fn document_post(&self, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let r = self
            .server
            .client
            .post(format!("{}/api/nanda/document{path}", self.url))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status();
        let text = r.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or_else(|_| json!({"non_json":true})),
        )
    }
    async fn document_setup(
        &self,
        register: bool,
    ) -> (
        document_fixture::Fixture,
        DelegatedPeer,
        String,
        Option<String>,
    ) {
        use nanda_disclosure::Registry;
        let dest = self.peer("document-recipient", 22).await;
        let now = chrono::Utc::now().timestamp();
        let d = document_fixture::Fixture::for_ids(
            self.owner,
            self.tenant,
            self.terms.agent_id,
            dest.id,
            now,
        );
        self.pin(self.terms.agent_id, d.source.as_ref()).await;
        let registry = Registry::read(&d.owner).unwrap();
        let (status,value)=self.document_owner("/configuration",json!({"expected_revision":self.held().await.revision,"control_plane_id":d.control,"subject":registry.subject})).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        for id in [d.source_id, d.destination] {
            let (status,value)=self.document_owner("/policy",json!({"expected_revision":self.held().await.revision,"agent_id":id,"policy":registry.policies[&id]})).await;
            assert_eq!(status, StatusCode::OK, "{value}");
        }
        let source = nasiko_server::agent_state::mint_state_token(&self.server.db, d.source_id)
            .await
            .unwrap();
        let mut wrong = d.output.clone();
        wrong.text.push('!');
        let before = serde_json::to_value(self.held().await).unwrap();
        let (status,_)=self.document_post(&source,"/prepare",json!({"expected_revision":self.held().await.revision,"task_id":d.preparation,"input":d.input,"output":wrong})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(before, serde_json::to_value(self.held().await).unwrap());
        let req = json!({"expected_revision":self.held().await.revision,"task_id":d.preparation,"input":d.input,"output":d.output});
        let (status, _) = self
            .document_post(&self.token, "/prepare", req.clone())
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, value) = self.document_post(&source, "/prepare", req).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["assessment"]["body"]["correct"], true);
        let request = json!({"expected_revision":self.held().await.revision,"preparation_id":d.preparation,"manifest":d.manifest});
        let (status, _) = self
            .document_post(&dest.state, "/offer", request.clone())
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, value) = self.document_post(&source, "/offer", request).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let link = if register {
            let (status,value)=self.document_owner("/consent",json!({"expected_revision":self.held().await.revision,"task_id":d.task,"approval":d.approved})).await;
            assert_eq!(status, StatusCode::OK, "{value}");
            Some(value["approval_digest"].as_str().unwrap().into())
        } else {
            None
        };
        (d, dest, source, link)
    }
    async fn document_export(
        &self,
        source: &str,
        task: Uuid,
        consent: &str,
    ) -> (StatusCode, Value) {
        let r = self
            .server
            .client
            .get(format!(
                "{}/api/nanda/document/export/{task}/{consent}",
                self.url
            ))
            .bearer_auth(source)
            .send()
            .await
            .unwrap();
        let s = r.status();
        (s, r.json().await.unwrap())
    }
}
fn inspect_disclosure_layers(v: &Value, canary: &str, private_b64: &str, depth: usize) {
    assert!(depth < 16);
    let encoded = serde_json::to_string(v).unwrap();
    assert!(!encoded.contains(canary));
    assert!(!encoded.contains(private_b64));
    match v {
        Value::Array(a) => {
            for item in a {
                inspect_disclosure_layers(item, canary, private_b64, depth + 1)
            }
        }
        Value::Object(o) => {
            for item in o.values() {
                inspect_disclosure_layers(item, canary, private_b64, depth + 1)
            }
        }
        Value::String(s) => {
            for engine in [&base64::engine::general_purpose::STANDARD, &URL_SAFE_NO_PAD] {
                if let Ok(bytes) = engine.decode(s) {
                    assert!(!String::from_utf8_lossy(&bytes).contains(canary));
                    if let Ok(decoded) = serde_json::from_slice::<Value>(&bytes) {
                        inspect_disclosure_layers(&decoded, canary, private_b64, depth + 1);
                    }
                }
            }
        }
        _ => {}
    }
}
#[tokio::test]
async fn native_document_release_has_separate_consent_and_exports_no_private_preparation() {
    let f = Fixture::start(4).await;
    let (d, dest, source, _) = f.document_setup(false).await;
    let (status, _) = f.document_export(&source, d.task, "unregistered").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status,value)=f.document_owner("/consent",json!({"expected_revision":f.held().await.revision,"task_id":d.task,"approval":d.approved})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let link = value["approval_digest"].as_str().unwrap();
    let (status, _) = f.document_export(&dest.state, d.task, link).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, value) = f.document_export(&source, d.task, link).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    inspect_disclosure_layers(&value, document_fixture::CANARY, &d.input.data, 0);
    let package: nanda_disclosure::Package =
        serde_json::from_value(value["package"].clone()).unwrap();
    nanda_disclosure::verify_package(&package, &d.pins(), chrono::Utc::now().timestamp()).unwrap();
    let did = sm_signing::did_key(sm_signing::SigAlg::Ed25519, &d.server.public_key_bytes());
    let pin = nanda_evidence_signing::PinnedKey::new(
        d.control.to_string(),
        format!("{did}#{}", did.trim_start_matches("did:key:")),
        did,
        d.server.public_key_bytes(),
    )
    .unwrap();
    let cose = base64::engine::general_purpose::STANDARD
        .decode(value["cose"].as_str().unwrap())
        .unwrap();
    assert!(
        pin.verify_cose(&d.control.to_string(), &cose, None)
            .is_err()
    );
    let original = pin
        .verify_disclosure_cose(&d.control.to_string(), &cose, None)
        .unwrap();
    let decoded: Value = serde_json::from_slice(original.payload()).unwrap();
    inspect_disclosure_layers(&decoded, document_fixture::CANARY, &d.input.data, 0);
    let retained = nanda_disclosure::Registry::read(&f.held().await).unwrap();
    assert_eq!(retained.preparations[&d.preparation].input, d.input);
    let (status, _) = f
        .document_post(
            &source,
            "/import",
            json!({"expected_version":0,"package":package}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        nanda_disclosure::Registry::read(&f.held().await)
            .unwrap()
            .imports
            .is_empty()
    );
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    f.server.cleanup().await;
}
#[tokio::test]
async fn native_document_import_rolls_back_both_writes_races_once_and_respects_native_kv_cas() {
    use nanda_disclosure::Registry;
    let f = Fixture::start(4).await;
    let (d, dest, source, link) = f.document_setup(true).await;
    let (_, export) = f
        .document_export(&source, d.task, link.as_ref().unwrap())
        .await;
    let request = json!({"expected_version":0,"package":export["package"]});
    let before = serde_json::to_value(f.held().await).unwrap();
    sqlx::raw_sql("CREATE FUNCTION fixture_fail_import() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected import failure'; END $$; CREATE TRIGGER fixture_import_failure BEFORE INSERT OR UPDATE ON agent_kv FOR EACH ROW EXECUTE FUNCTION fixture_fail_import()").execute(&f.server.db).await.unwrap();
    let (status, _) = f
        .document_post(&dest.state, "/import", request.clone())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(serde_json::to_value(f.held().await).unwrap(), before);
    sqlx::raw_sql(
        "DROP TRIGGER fixture_import_failure ON agent_kv; DROP FUNCTION fixture_fail_import()",
    )
    .execute(&f.server.db)
    .await
    .unwrap();
    sqlx::raw_sql("CREATE FUNCTION fixture_fail_action_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected journal failure'; END $$; CREATE TRIGGER fixture_action_write_failure BEFORE UPDATE ON nanda_action_owners FOR EACH ROW EXECUTE FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    let (status, _) = f
        .document_post(&dest.state, "/import", request.clone())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(serde_json::to_value(f.held().await).unwrap(), before);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_kv WHERE agent_id=$1")
        .bind(dest.id)
        .fetch_one(&f.server.db)
        .await
        .unwrap();
    assert_eq!(count, 0);
    sqlx::raw_sql("DROP TRIGGER fixture_action_write_failure ON nanda_action_owners; DROP FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    let ((sa, a), (sb, b)) = tokio::join!(
        f.document_post(&dest.state, "/import", request.clone()),
        f.document_post(&dest.state, "/import", request.clone())
    );
    assert_eq!(sa, StatusCode::OK, "{a}");
    assert_eq!(sb, StatusCode::OK, "{b}");
    assert_ne!(a["identical_retry"], b["identical_retry"]);
    assert_eq!(a["version"], 1);
    assert_eq!(a["key"], b["key"]);
    let key = a["key"].as_str().unwrap();
    let held = f.held().await;
    let registry = Registry::read(&held).unwrap();
    assert_eq!(registry.imports.len(), 1);
    assert_eq!(registry.used_nonces.len(), 1);
    let before = serde_json::to_value(held).unwrap();
    let (status, replay) = f
        .document_post(&dest.state, "/import", request.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["identical_retry"], true);
    assert_eq!(serde_json::to_value(f.held().await).unwrap(), before);
    let url = f.server.url(&format!("/api/agent-state/kv/{key}"));
    let row: Value = f
        .server
        .client
        .get(&url)
        .bearer_auth(&dest.state)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(row["version"], 1);
    inspect_disclosure_layers(&row, document_fixture::CANARY, &d.input.data, 0);
    let alien = f
        .server
        .client
        .get(&url)
        .bearer_auth(&source)
        .send()
        .await
        .unwrap();
    assert_eq!(alien.status(), StatusCode::NOT_FOUND);
    let changed = f
        .server
        .client
        .put(&url)
        .bearer_auth(&dest.state)
        .header("if-match", "1")
        .json(&json!({"value":{"changed":true}}))
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status(), StatusCode::OK);
    let (status, _) = f.document_post(&dest.state, "/import", request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(serde_json::to_value(f.held().await).unwrap(), before);
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    f.server.cleanup().await;
}
#[tokio::test]
async fn native_document_current_withdrawal_policy_and_dispute_block_import() {
    for change in [
        "prewithdrawal",
        "withdrawal",
        "source-policy",
        "destination-policy",
        "dispute",
    ] {
        let f = Fixture::start(4).await;
        let (d, dest, source, link) = f.document_setup(change != "prewithdrawal").await;
        if change == "prewithdrawal" {
            let (status,value)=f.document_owner("/withdrawal",json!({"expected_revision":f.held().await.revision,"approval":d.approved,"withdrawal":d.withdrawal()})).await;
            assert_eq!(status, StatusCode::OK, "{value}");
            let (status,_)=f.document_owner("/consent",json!({"expected_revision":f.held().await.revision,"task_id":d.task,"approval":d.approved})).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        } else {
            let (status, export) = f
                .document_export(&source, d.task, link.as_ref().unwrap())
                .await;
            assert_eq!(status, StatusCode::OK, "{export}");
            let (status,value)=match change {"withdrawal"=>f.document_owner("/withdrawal",json!({"expected_revision":f.held().await.revision,"approval":d.approved,"withdrawal":d.withdrawal()})).await,"dispute"=>f.document_owner("/status",json!({"expected_revision":f.held().await.revision,"task_id":d.task,"state":"disputed"})).await,_=>{let id=if change=="source-policy"{d.source_id}else{d.destination};f.document_owner("/policy",json!({"expected_revision":f.held().await.revision,"agent_id":id,"policy":document_fixture::policy(2,d.now)})).await}};
            assert_eq!(status, StatusCode::OK, "{value}");
            let (status, _) = f
                .document_post(
                    &dest.state,
                    "/import",
                    json!({"expected_version":0,"package":export["package"]}),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{change}");
            let (status, _) = f
                .document_export(&source, d.task, link.as_ref().unwrap())
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{change}");
        }
        let held = f.held().await;
        let r = nanda_disclosure::Registry::read(&held).unwrap();
        assert!(r.imports.is_empty());
        assert!(r.used_nonces.is_empty());
        assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
        f.server.cleanup().await;
    }
}

// Earned Scope uses the same native fixture, sender and independently durable
// provider as ACT. Synthetic signed observations qualify admission semantics;
// these are not measurements of a deployed model's reliability.
impl Fixture {
    async fn earned_post(&self, path: &str, body: Value) -> Value {
        let response = common::as_superuser(
            self.server
                .client
                .post(format!("{}/api/nanda/earned-scope{path}", self.url)),
            &self.owner.to_string(),
            "admin",
        )
        .json(&body)
        .send()
        .await
        .unwrap();
        let status = response.status();
        let value: Value = response.json().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {value}");
        value
    }
    async fn earned(maximum: u64) -> (Self, Uuid, nanda_earned_scope::Config) {
        let mut f = Self::guarded(
            maximum,
            vec![Arc::new(nanda_earned_scope::EarnedScopeGuard)],
        )
        .await;
        f.terms.required_checks = vec![nanda_earned_scope::CHECK.into()];
        f.policy().await;
        f.activate().await;
        let scope = Uuid::new_v4();
        let did = |seed: u8| {
            let key = sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[seed; 32]).unwrap();
            sm_signing::did_key(sm_signing::SigAlg::Ed25519, &key.public_key_bytes())
        };
        let config = nanda_earned_scope::Config {
            agent_id: f.terms.agent_id,
            connector_id: f.connector,
            tool: "reserve".into(),
            resources: vec!["qualification-slot".into()],
            routine_resources: vec!["qualification-slot".into()],
            playbook_digest: digest(b"native-reservation-playbook"),
            subject_did: did(40),
            principal_did: did(3),
            counterparty_did: did(41),
            reviewer_did: Some(did(42)),
            proctors: (20_u8..23)
                .map(|seed| nanda_earned_scope::Proctor {
                    did: did(seed),
                    independence_group: format!("fixture-group-{seed}"),
                })
                .collect(),
            expires_at: f.terms.expires_at,
        };
        f.earned_post(
            "",
            json!({"expected_revision":f.held().await.revision,"scope_id":scope,"config":config}),
        )
        .await;
        f.earned_post("/bind",json!({"expected_revision":f.held().await.revision,"scope_id":scope,"policy_id":f.terms.policy_id})).await;
        (f, scope, config)
    }
}

fn earned_receipt(
    owner: &Owner,
    key: &dyn sm_signing::Signer,
    scope: Uuid,
    playbook: &str,
    event: nanda_earned_scope::Event,
    now: i64,
) -> Value {
    let registry = nanda_earned_scope::Registry::read(owner).unwrap();
    let did = sm_signing::did_key(sm_signing::SigAlg::Ed25519, &key.public_key_bytes());
    let head = registry.heads.get(&did);
    let payload = nanda_earned_scope::Observation {
        format: nanda_earned_scope::PROFILE.into(),
        scope_id: scope,
        playbook_digest: playbook.into(),
        sequence: head.map_or(1, |h| h.sequence + 1),
        event,
    };
    let at = chrono::DateTime::from_timestamp(now, 0)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    nanda_task_evidence::attestation::issue(
        key,
        Uuid::new_v4(),
        &at,
        json!(payload),
        head.map(|h| h.link.as_str()),
    )
    .unwrap()
}

#[tokio::test]
#[serial]
async fn earned_scope_native_probation_receipts_replay_and_isolation() {
    use nanda_earned_scope::{Event, Mode, Registry, TicketKind};
    let (f, scope, config) = Fixture::earned(8).await;
    let op = f.prepare().await;
    assert!(f.call(op, 1).await.get("error").is_some());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    let state = f.held().await;
    assert_eq!(
        Registry::read(&state).unwrap().scopes[&scope].tickets[0].kind,
        TicketKind::GuardBlock
    );
    assert_eq!(state.spent, 0);
    f.earned_post(
        "/approve",
        json!({"expected_revision":state.revision,"operation_id":op}),
    )
    .await;
    assert!(f.call(op, 2).await.get("error").is_none());
    assert_eq!(f.provider.effects().await, 1);
    let state = f.held().await;
    let claim: &Value = &state.operations[&op].constraints["earned_scope_claim"];
    assert_eq!(claim["mode"], "supervised");
    assert_eq!(
        state.decisions.last().unwrap()["action"]["params"]["nanda.earned-scope"]["mode"],
        "supervised"
    );
    let cp = sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[41; 32]).unwrap();
    let receipt = earned_receipt(
        &state,
        cp.as_ref(),
        scope,
        &config.playbook_digest,
        Event::Outcome {
            operation_id: op,
            severe: false,
        },
        chrono::Utc::now().timestamp(),
    );
    let raw = serde_json::to_string(&receipt).unwrap();
    let duplicate_members = raw.replacen(
        "\"version\":\"arp/0.2\"",
        "\"version\":\"arp/0.2\",\"version\":\"arp/0.2\"",
        1,
    );
    assert_ne!(raw, duplicate_members);
    let refused = common::as_superuser(
        f.server
            .client
            .post(format!("{}/api/nanda/earned-scope/observation", f.url)),
        &f.owner.to_string(),
        "admin",
    )
    .header("content-type", "application/json")
    .body(format!(
        "{{\"expected_revision\":{},\"receipt\":{}}}",
        state.revision, duplicate_members
    ))
    .send()
    .await
    .unwrap();
    assert_eq!(refused.status(), 400);
    assert_eq!(f.held().await.revision, state.revision);
    f.earned_post(
        "/observation",
        json!({"expected_revision":state.revision,"receipt":receipt}),
    )
    .await;
    let state = f.held().await;
    let revision = state.revision;
    assert_eq!(
        Registry::read(&state).unwrap().scopes[&scope].outcomes[0].mode,
        Mode::Supervised
    );
    let duplicate = f
        .earned_post(
            "/observation",
            json!({"expected_revision":revision,"receipt":receipt}),
        )
        .await;
    assert_eq!(duplicate["inserted"], false);
    assert_eq!(f.held().await.revision, revision);
    f.call(op, 3).await;
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.held().await.revision, revision);
    let unauth = f
        .server
        .client
        .get(format!("{}/api/nanda/earned-scope", f.url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    let alien = common::as_superuser(
        f.server
            .client
            .get(format!("{}/api/nanda/earned-scope", f.url)),
        &Uuid::new_v4().to_string(),
        "admin",
    )
    .send()
    .await
    .unwrap();
    assert!(!alien.status().is_success());
    f.earned_post(
        "/revoke",
        json!({"expected_revision":revision,"scope_id":scope}),
    )
    .await;
    let second = f.prepare().await;
    assert!(f.call(second, 4).await.get("error").is_some());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 1);
    f.server.cleanup().await;
}

#[tokio::test]
#[serial]
async fn earned_scope_native_shared_budget_is_atomic_and_rolls_back_with_evidence() {
    use nanda_earned_scope::{Event, Level, Registry, Stratum, TestKind};
    let (f, scope, config) = Fixture::earned(1000).await;
    let now = chrono::Utc::now().timestamp();
    // Seed the native journal from real signatures and the same pure transition
    // functions, inside the native SQL transaction. These seed observations are
    // synthetic; only the calls below exercise the independent provider.
    f.gate
        .mutate(f.owner, None, |state, _, signer| {
            let keys: Vec<_> = (20_u8..23)
                .map(|n| sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[n; 32]).unwrap())
                .collect();
            for stratum in [Stratum::Routine, Stratum::Boundary] {
                for _ in 0..54 {
                    let t = Registry::test(
                        state,
                        scope,
                        Uuid::new_v4(),
                        TestKind::Proctor,
                        stratum,
                        now,
                    )?;
                    for key in &keys {
                        let receipt = earned_receipt(
                            state,
                            key.as_ref(),
                            scope,
                            &config.playbook_digest,
                            Event::Score {
                                task_id: t.id,
                                severe: false,
                                confidence_bps: 9900,
                            },
                            now,
                        );
                        Registry::ingest(state, &canonical(&receipt)?, signer, now)?;
                    }
                }
            }
            let cp = sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[41; 32]).unwrap();
            let guards: Vec<Arc<dyn nanda_action_gate::state::Guard>> =
                vec![Arc::new(nanda_earned_scope::EarnedScopeGuard)];
            for _ in 0..60 {
                let id = Uuid::new_v4();
                state.prepare(
                    id,
                    f.terms.policy_id,
                    nanda_action_gate::state::Request {
                        resource: "qualification-slot".into(),
                        quantity: 1,
                    },
                    now + 300,
                    now,
                )?;
                Registry::approve(state, id, now)?;
                let call = nanda_action_gate::Call {
                    owner: f.owner,
                    generic_transport: true,
                    agent: f.terms.agent_id,
                    connector: f.connector,
                    endpoint: f.provider.profile.endpoint.clone(),
                    flow: Some(f.terms.flow_id.clone()),
                    tool: "reserve".into(),
                    arguments: json!({"resource":"qualification-slot","quantity":1}),
                    http: None,
                };
                state.claim(signer, &call, id, &json!({}), &guards, now)?;
                let receipt = earned_receipt(
                    state,
                    cp.as_ref(),
                    scope,
                    &config.playbook_digest,
                    Event::Outcome {
                        operation_id: id,
                        severe: false,
                    },
                    now,
                );
                Registry::ingest(state, &canonical(&receipt)?, signer, now)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let state = f.held().await;
    assert_eq!(
        Registry::read(&state).unwrap().scopes[&scope].level,
        Level::L1
    );
    let a = f.prepare().await;
    let b = f.prepare().await;
    let c = f.prepare().await;
    let d = f.prepare().await;
    let e = f.prepare().await;
    let before = json!(f.held().await);
    sqlx::raw_sql("CREATE FUNCTION fixture_fail_action_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected journal failure'; END $$; CREATE TRIGGER fixture_action_write_failure BEFORE UPDATE ON nanda_action_owners FOR EACH ROW EXECUTE FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    assert!(f.call(a, 1).await.get("error").is_some());
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 0);
    assert_eq!(json!(f.held().await), before);
    sqlx::raw_sql("DROP TRIGGER fixture_action_write_failure ON nanda_action_owners; DROP FUNCTION fixture_fail_action_write()").execute(&f.server.db).await.unwrap();
    let (aa, bb, cc, dd, ee) = tokio::join!(
        f.call(a, 2),
        f.call(b, 3),
        f.call(c, 4),
        f.call(d, 5),
        f.call(e, 6)
    );
    let replies = [aa, bb, cc, dd, ee];
    assert_eq!(
        replies.iter().filter(|v| v.get("error").is_none()).count(),
        4,
        "{replies:?}"
    );
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 4);
    assert_eq!(f.provider.effects().await, 4);
    let state = f.held().await;
    let r = Registry::read(&state).unwrap();
    assert_eq!(r.canary_used, 4);
    // Reconstruct the gate from the durable encrypted row. No in-memory counter
    // is authoritative, and replaying a claimed operation spends nothing.
    let restored = NativeGate::new(
        f.server.db.clone(),
        Settings {
            format: "nanda.action-bindings/1".into(),
            tenant_id: f.tenant,
            bindings: vec![Binding {
                connector_id: f.connector,
                tool: "reserve".into(),
                profile: f.provider.profile.clone(),
            }],
        },
        Arc::from(sm_signing::load_signer(sm_signing::SigAlg::Ed25519, &[3; 32]).unwrap()),
        3600,
    )
    .unwrap();
    assert_eq!(
        Registry::read(&restored.read(f.owner).await.unwrap())
            .unwrap()
            .canary_used,
        4
    );
    let revision = state.revision;
    for op in [a, b, c, d, e] {
        if state.operations[&op].state != "prepared" {
            f.call(op, 10).await;
        }
    }
    assert_eq!(f.held().await.revision, revision);
    assert_eq!(f.provider.calls.load(Ordering::SeqCst), 4);
    f.server.cleanup().await;
}
