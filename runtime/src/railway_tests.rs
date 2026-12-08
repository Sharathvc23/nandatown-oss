use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use super::*;
use crate::{ContainerId, ContainerRuntime, DeploymentSpec, RuntimeError, RuntimeState};

/// Railway as a script: each call is recorded, and answered by the first rule whose key the
/// query contains.
struct FakeApi {
    calls: Mutex<Vec<(String, Value)>>,
    rules: Vec<(&'static str, Value)>,
}

impl FakeApi {
    fn new(rules: Vec<(&'static str, Value)>) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            rules,
        })
    }
    fn calls_to(&self, op: &str) -> Vec<Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(q, _)| q.contains(op))
            .map(|(_, v)| v.clone())
            .collect()
    }
}

#[async_trait]
impl RailwayApi for FakeApi {
    async fn call(&self, query: &str, variables: Value) -> crate::Result<Value> {
        self.calls
            .lock()
            .unwrap()
            .push((query.to_owned(), variables));
        for (key, answer) in &self.rules {
            if query.contains(key) {
                return Ok(answer.clone());
            }
        }
        Err(RuntimeError::Internal(format!("unscripted call: {query}")))
    }
}

const AGENT: &str = "c757a7e1-bba8-4138-bea4-d22dc377e2ea";

fn cfg() -> RailwayConfig {
    RailwayConfig {
        project_id: "proj".into(),
        environment_id: "env".into(),
        service_prefix: DEFAULT_SERVICE_PREFIX.into(),
        status_ttl: Duration::from_secs(60),
    }
}

fn services(present: bool) -> (&'static str, Value) {
    let edges = if present {
        json!([{"node": {"id": "svc-1", "name": format!("nasiko-{AGENT}")}},
               {"node": {"id": "svc-other", "name": "runtime"}}])
    } else {
        json!([{"node": {"id": "svc-other", "name": "runtime"}}])
    };
    (
        "project(id",
        json!({"project": {"services": {"edges": edges}}}),
    )
}

fn latest(status: &str) -> (&'static str, Value) {
    (
        "deployments(",
        json!({"deployments": {"edges": [{"node": {"id": "dep-9", "status": status}}]}}),
    )
}

fn variables() -> (&'static str, Value) {
    (
        "variables(",
        json!({"variables": {"RAILWAY_PRIVATE_DOMAIN": "nasiko-agent.railway.internal",
                                       PORT_VAR: "8000", "OPENAI_API_KEY": "router-jwt"}}),
    )
}

fn spec(seed: bool) -> DeploymentSpec {
    DeploymentSpec {
        container_id: ContainerId::from(AGENT),
        name: "nanda-chapter".to_owned(),
        image: "runtime.example/nasiko/nanda-chapter:0.1.7".to_owned(),
        min_replicas: 1,
        max_replicas: 1,
        replica_target: None,
        env_vars: HashMap::from([("OPENAI_API_KEY".to_owned(), "router-jwt".to_owned())]),
        ports: vec![8000],
        resources: None,
        image_pull_secret_name: None,
        image_pull_credential_seed: seed.then(|| {
            (
                "pull-user".to_owned(),
                "pull-token".to_owned(),
                "runtime.example".to_owned(),
            )
        }),
        harden: false,
        network_override: None,
        workload_kind: Default::default(),
        writable: false,
        writable_path: None,
        owner_id: uuid::Uuid::nil(),
        force_pull: false,
        parkable: false,
        overrides: Default::default(),
    }
}

#[tokio::test]
async fn first_deploy_creates_a_service_pulling_from_the_registry_with_the_deploy_env() {
    let api = FakeApi::new(vec![
        services(false),
        ("serviceCreate", json!({"serviceCreate": {"id": "svc-1"}})),
        (
            "serviceInstanceDeployV2",
            json!({"serviceInstanceDeployV2": "dep-1"}),
        ),
    ]);
    let runtime = RailwayRuntime::new(api.clone(), cfg());
    let status = runtime.deploy(&spec(true)).await.unwrap();
    assert_eq!(status.state, RuntimeState::Pending);

    let created = api.calls_to("serviceCreate");
    assert_eq!(created.len(), 1);
    let input = &created[0]["input"];
    assert_eq!(input["name"], format!("nasiko-{AGENT}"));
    assert_eq!(input["projectId"], "proj");
    assert_eq!(input["environmentId"], "env");
    assert_eq!(
        input["source"]["image"],
        "runtime.example/nasiko/nanda-chapter:0.1.7"
    );
    assert_eq!(
        input["registryCredentials"],
        json!({"username": "pull-user", "password": "pull-token"})
    );
    assert_eq!(input["variables"]["OPENAI_API_KEY"], "router-jwt");
    assert_eq!(input["variables"][PORT_VAR], "8000");
    assert_eq!(input["variables"]["PORT"], "8000");
    // Started explicitly, after creation: Railway does not reliably start one itself.
    let deployed = api.calls_to("serviceInstanceDeployV2");
    assert_eq!(deployed.len(), 1);
    assert_eq!(deployed[0]["s"], "svc-1");
}

#[tokio::test]
async fn redeploy_replaces_the_env_then_updates_the_image_then_deploys() {
    let api = FakeApi::new(vec![
        services(true),
        (
            "variableCollectionUpsert",
            json!({"variableCollectionUpsert": true}),
        ),
        (
            "serviceInstanceUpdate",
            json!({"serviceInstanceUpdate": true}),
        ),
        (
            "serviceInstanceDeployV2",
            json!({"serviceInstanceDeployV2": "dep-10"}),
        ),
    ]);
    let runtime = RailwayRuntime::new(api.clone(), cfg());
    runtime.deploy(&spec(false)).await.unwrap();

    assert!(api.calls_to("serviceCreate").is_empty());
    let upsert = &api.calls_to("variableCollectionUpsert")[0]["input"];
    assert_eq!(upsert["serviceId"], "svc-1");
    assert_eq!(upsert["replace"], true);
    assert_eq!(upsert["skipDeploys"], true);
    let update = &api.calls_to("serviceInstanceUpdate")[0];
    assert_eq!(
        update["input"]["source"]["image"],
        "runtime.example/nasiko/nanda-chapter:0.1.7"
    );
    // No fresh credential on a later deploy: the one stored at creation stays.
    assert!(update["input"].get("registryCredentials").is_none());
    assert_eq!(api.calls_to("serviceInstanceDeployV2").len(), 1);
}

#[tokio::test]
async fn a_successful_deployment_is_running_at_its_private_domain_and_port() {
    let api = FakeApi::new(vec![services(true), latest("SUCCESS"), variables()]);
    let runtime = RailwayRuntime::new(api.clone(), cfg());
    let status = runtime.status(&ContainerId::from(AGENT)).await.unwrap();
    assert_eq!(status.state, RuntimeState::Running);
    assert_eq!(status.replicas_live, 1);
    assert_eq!(
        status.endpoint.as_deref(),
        Some("http://nasiko-agent.railway.internal:8000")
    );
    assert!(runtime.is_serving(&ContainerId::from(AGENT)).await.unwrap());
    // The second question was answered from the status cache.
    assert_eq!(api.calls_to("deployments(").len(), 1);
}

#[tokio::test]
async fn railway_states_map_to_lifecycle_states() {
    for (railway, ours) in [
        ("FAILED", RuntimeState::Failed),
        ("CRASHED", RuntimeState::Crashed),
        ("DEPLOYING", RuntimeState::Pending),
        ("REMOVED", RuntimeState::Stopped),
        ("SOMETHING_NEW", RuntimeState::Unknown),
    ] {
        let api = FakeApi::new(vec![services(true), latest(railway)]);
        let status = RailwayRuntime::new(api, cfg())
            .status(&ContainerId::from(AGENT))
            .await
            .unwrap();
        assert_eq!(status.state, ours, "{railway}");
        assert!(status.endpoint.is_none());
    }
}

#[tokio::test]
async fn an_agent_with_no_service_is_unknown_and_has_no_endpoint() {
    let api = FakeApi::new(vec![services(false)]);
    let runtime = RailwayRuntime::new(api, cfg());
    let id = ContainerId::from(AGENT);
    assert_eq!(
        runtime.status(&id).await.unwrap().state,
        RuntimeState::Unknown
    );
    assert!(matches!(
        runtime.endpoint(&id).await,
        Err(RuntimeError::ContainerNotFound(_))
    ));
    assert!(matches!(
        runtime.restart(&id).await,
        Err(RuntimeError::ContainerNotFound(_))
    ));
    runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn scale_to_zero_removes_the_live_deployment_and_destroy_deletes_the_service() {
    let api = FakeApi::new(vec![
        services(true),
        latest("SUCCESS"),
        ("deploymentRemove", json!({"deploymentRemove": true})),
        ("serviceDelete", json!({"serviceDelete": true})),
    ]);
    let runtime = RailwayRuntime::new(api.clone(), cfg());
    let id = ContainerId::from(AGENT);
    runtime.scale(&id, 0).await.unwrap();
    assert_eq!(api.calls_to("deploymentRemove")[0]["id"], "dep-9");
    runtime.destroy(&id).await.unwrap();
    assert_eq!(
        api.calls_to("serviceDelete")[0],
        json!({"id": "svc-1", "e": "env"})
    );
}

#[tokio::test]
async fn list_reports_only_this_backends_services() {
    let api = FakeApi::new(vec![services(true), latest("SUCCESS"), variables()]);
    let listed = RailwayRuntime::new(api, cfg()).list().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].container_id.as_str(), AGENT);
}

#[tokio::test]
async fn logs_come_from_the_latest_deployment() {
    let api = FakeApi::new(vec![
        services(true),
        latest("SUCCESS"),
        (
            "deploymentLogs",
            json!({"deploymentLogs": [{"message": "a"}, {"message": "b"}]}),
        ),
    ]);
    let runtime = RailwayRuntime::new(api.clone(), cfg());
    assert_eq!(
        runtime
            .logs(&ContainerId::from(AGENT), 50_000)
            .await
            .unwrap(),
        vec!["a", "b"]
    );
    assert_eq!(api.calls_to("deploymentLogs")[0]["n"], 10_000);
}

#[tokio::test]
async fn build_is_unsupported() {
    let runtime = RailwayRuntime::new(FakeApi::new(vec![]), cfg());
    assert!(matches!(
        runtime.build(b"", "x:1").await,
        Err(RuntimeError::Unsupported(_))
    ));
}

#[test]
fn graphql_errors_are_errors_even_on_http_200() {
    let body = json!({"errors": [{"message": "Not Authorized"}], "data": null});
    let err = graphql_data(body, true).unwrap_err();
    assert!(err.to_string().contains("Not Authorized"));
    assert_eq!(
        graphql_data(json!({"data": {"x": 1}}), true).unwrap(),
        json!({"x": 1})
    );
}
