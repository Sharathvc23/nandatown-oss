//! `ContainerRuntime` on Railway: one Railway service per agent, in the project and environment
//! the control plane itself runs in.
//!
//! The image is the one the control plane's own OCI registry already holds (`nasiko deploy`
//! builds and pushes it); Railway pulls it from there with the per-agent pull credential the
//! registry mints on first deploy (`DeploymentSpec::image_pull_credential_seed`, the same
//! credential the Kubernetes backend seeds into an image-pull Secret). The deployment's
//! environment — the LLM router token included — becomes the service's variables, so nothing
//! about an agent's wiring is done by hand.
//!
//! The agent is reached on Railway's private network, at `RAILWAY_PRIVATE_DOMAIN` (read back
//! from the service, never derived) and the deployment's first port, which this backend records
//! on the service as `NASIKO_AGENT_PORT` and also exports as `PORT`.
//!
//! Builds are not done here: [`build`](RailwayRuntime::build) is `Unsupported`, because Railway
//! deploys images, and the registry is where images come from.
//!
//! Configuration (see [`RailwayConfig::from_env`] and [`HttpRailwayApi::from_env`]):
//! `RAILWAY_PROJECT_ID` and `RAILWAY_ENVIRONMENT_ID` (Railway sets both on every service),
//! and one credential: `RAILWAY_API_TOKEN` (account or workspace token, sent as a bearer) or
//! `RAILWAY_PROJECT_TOKEN` (a project token for this environment, sent as
//! `Project-Access-Token`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{
    BuildReport, ContainerId, ContainerRuntime, DeploymentSpec, DeploymentStatus, Result,
    RuntimeError, RuntimeState,
};

pub const DEFAULT_API_URL: &str = "https://backboard.railway.com/graphql/v2";
pub const DEFAULT_SERVICE_PREFIX: &str = "nasiko-";
/// The service variable this backend records the agent's port in.
pub const PORT_VAR: &str = "NASIKO_AGENT_PORT";
const MAX_LOG_LINES: u32 = 10_000;

/// One GraphQL call against Railway's public API. A trait so the backend can be tested
/// without the network.
#[async_trait]
pub trait RailwayApi: Send + Sync {
    /// Returns the response's `data`; a response carrying `errors` is an `Err`.
    async fn call(&self, query: &str, variables: Value) -> Result<Value>;
}

/// The credential the control plane presents to Railway.
#[derive(Clone)]
pub enum RailwayAuth {
    /// An account or workspace token: `Authorization: Bearer`.
    Bearer(String),
    /// A project token, scoped to one project environment: `Project-Access-Token`.
    ProjectToken(String),
}

pub struct HttpRailwayApi {
    client: reqwest::Client,
    url: String,
    auth: RailwayAuth,
}

impl HttpRailwayApi {
    pub fn new(url: impl Into<String>, auth: RailwayAuth) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("nasiko-runtime-railway")
            .build()
            .map_err(|e| RuntimeError::Internal(format!("railway http client: {e}")))?;
        Ok(Self {
            client,
            url: url.into(),
            auth,
        })
    }

    /// `RAILWAY_API_TOKEN` or `RAILWAY_PROJECT_TOKEN` (exactly one), and optionally
    /// `NASIKO_RAILWAY_API_URL`.
    pub fn from_env() -> Result<Self> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let auth = match (get("RAILWAY_API_TOKEN"), get("RAILWAY_PROJECT_TOKEN")) {
            (Some(t), None) => RailwayAuth::Bearer(t),
            (None, Some(t)) => RailwayAuth::ProjectToken(t),
            (Some(_), Some(_)) => {
                return Err(RuntimeError::InvalidSpec(
                    "set one of RAILWAY_API_TOKEN or RAILWAY_PROJECT_TOKEN, not both".into(),
                ));
            }
            (None, None) => {
                return Err(RuntimeError::InvalidSpec(
                    "AGENT_RUNTIME=railway needs RAILWAY_API_TOKEN or RAILWAY_PROJECT_TOKEN".into(),
                ));
            }
        };
        Self::new(
            get("NASIKO_RAILWAY_API_URL").unwrap_or_else(|| DEFAULT_API_URL.into()),
            auth,
        )
    }
}

#[async_trait]
impl RailwayApi for HttpRailwayApi {
    async fn call(&self, query: &str, variables: Value) -> Result<Value> {
        let request = self
            .client
            .post(&self.url)
            .json(&json!({"query": query, "variables": variables}));
        let request = match &self.auth {
            RailwayAuth::Bearer(t) => request.bearer_auth(t),
            RailwayAuth::ProjectToken(t) => request.header("Project-Access-Token", t),
        };
        let response = request
            .send()
            .await
            .map_err(|e| RuntimeError::BackendUnreachable(format!("railway api: {e}")))?;
        let status = response.status();
        let body: Value = response.json().await.map_err(|e| {
            RuntimeError::BackendUnreachable(format!("railway api ({status}): {e}"))
        })?;
        graphql_data(body, status.is_success())
    }
}

fn graphql_data(body: Value, http_ok: bool) -> Result<Value> {
    if let Some(errors) = body
        .get("errors")
        .and_then(Value::as_array)
        .filter(|e| !e.is_empty())
    {
        let messages: Vec<&str> = errors
            .iter()
            .filter_map(|e| e["message"].as_str())
            .collect();
        return Err(RuntimeError::Internal(format!(
            "railway api: {}",
            messages.join("; ")
        )));
    }
    if !http_ok {
        return Err(RuntimeError::BackendUnreachable(format!(
            "railway api: {body}"
        )));
    }
    Ok(body.get("data").cloned().unwrap_or(Value::Null))
}

#[derive(Clone, Debug)]
pub struct RailwayConfig {
    pub project_id: String,
    pub environment_id: String,
    /// Prefix of every service this backend owns; the rest of the name is the container id.
    pub service_prefix: String,
    /// How long a status answer is reused: `is_serving` runs on every proxied request.
    pub status_ttl: Duration,
}

impl RailwayConfig {
    pub fn from_env() -> Result<Self> {
        let need = |k: &str| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| {
                    RuntimeError::InvalidSpec(format!("AGENT_RUNTIME=railway needs {k}"))
                })
        };
        Ok(Self {
            project_id: need("RAILWAY_PROJECT_ID")?,
            environment_id: need("RAILWAY_ENVIRONMENT_ID")?,
            service_prefix: std::env::var("NASIKO_RAILWAY_SERVICE_PREFIX")
                .unwrap_or_else(|_| DEFAULT_SERVICE_PREFIX.into()),
            status_ttl: Duration::from_secs(5),
        })
    }
}

pub struct RailwayRuntime {
    api: Arc<dyn RailwayApi>,
    cfg: RailwayConfig,
    /// Service name -> service id. Ids never change for a name; a deleted service is dropped.
    services: Mutex<HashMap<String, String>>,
    /// Service id -> private endpoint. Fixed for the life of the service.
    endpoints: Mutex<HashMap<String, String>>,
    statuses: Mutex<HashMap<ContainerId, (Instant, DeploymentStatus)>>,
}

const SERVICES: &str = "query($id:String!){project(id:$id){services{edges{node{id name}}}}}";
const CREATE: &str = "mutation($input:ServiceCreateInput!){serviceCreate(input:$input){id}}";
const UPSERT_VARS: &str =
    "mutation($input:VariableCollectionUpsertInput!){variableCollectionUpsert(input:$input)}";
const UPDATE_INSTANCE: &str = "mutation($s:String!,$e:String,$input:ServiceInstanceUpdateInput!)\
     {serviceInstanceUpdate(serviceId:$s,environmentId:$e,input:$input)}";
const DEPLOY: &str =
    "mutation($s:String!,$e:String!){serviceInstanceDeployV2(serviceId:$s,environmentId:$e)}";
const VARIABLES: &str = "query($p:String!,$e:String!,$s:String!)\
     {variables(projectId:$p,environmentId:$e,serviceId:$s)}";
const LATEST: &str =
    "query($input:DeploymentListInput!){deployments(first:1,input:$input){edges{node{id status}}}}";
const RESTART: &str = "mutation($id:String!){deploymentRestart(id:$id)}";
const REMOVE: &str = "mutation($id:String!){deploymentRemove(id:$id)}";
const DELETE: &str = "mutation($id:String!,$e:String){serviceDelete(id:$id,environmentId:$e)}";
const LOGS: &str = "query($id:String!,$n:Int){deploymentLogs(deploymentId:$id,limit:$n){message}}";

/// Railway's deployment status, as this crate's lifecycle state.
pub fn map_status(status: &str) -> RuntimeState {
    match status {
        "SUCCESS" => RuntimeState::Running,
        "BUILDING" | "DEPLOYING" | "INITIALIZING" | "QUEUED" | "WAITING" | "NEEDS_APPROVAL" => {
            RuntimeState::Pending
        }
        "CRASHED" => RuntimeState::Crashed,
        "FAILED" => RuntimeState::Failed,
        "REMOVED" | "REMOVING" | "SLEEPING" | "SKIPPED" => RuntimeState::Stopped,
        _ => RuntimeState::Unknown,
    }
}

fn status_of(
    id: &ContainerId,
    state: RuntimeState,
    endpoint: Option<String>,
    message: Option<String>,
) -> DeploymentStatus {
    DeploymentStatus {
        container_id: id.clone(),
        replicas_live: u32::from(state == RuntimeState::Running),
        state,
        endpoint,
        message,
        restart_count: 0,
    }
}

impl RailwayRuntime {
    pub fn new(api: Arc<dyn RailwayApi>, cfg: RailwayConfig) -> Self {
        Self {
            api,
            cfg,
            services: Mutex::new(HashMap::new()),
            endpoints: Mutex::new(HashMap::new()),
            statuses: Mutex::new(HashMap::new()),
        }
    }

    pub fn from_env() -> Result<Self> {
        Ok(Self::new(
            Arc::new(HttpRailwayApi::from_env()?),
            RailwayConfig::from_env()?,
        ))
    }

    fn service_name(&self, id: &ContainerId) -> String {
        let slug: String = id
            .as_str()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        format!("{}{slug}", self.cfg.service_prefix)
    }

    /// Every service in the project, by name.
    async fn all_services(&self) -> Result<HashMap<String, String>> {
        let data = self
            .api
            .call(SERVICES, json!({"id": self.cfg.project_id}))
            .await?;
        let mut found = HashMap::new();
        for edge in data["project"]["services"]["edges"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let (Some(id), Some(name)) =
                (edge["node"]["id"].as_str(), edge["node"]["name"].as_str())
            {
                found.insert(name.to_owned(), id.to_owned());
            }
        }
        *self.services.lock().unwrap() = found.clone();
        Ok(found)
    }

    async fn find(&self, id: &ContainerId) -> Result<Option<String>> {
        let name = self.service_name(id);
        if let Some(found) = self.services.lock().unwrap().get(&name) {
            return Ok(Some(found.clone()));
        }
        Ok(self.all_services().await?.get(&name).cloned())
    }

    async fn latest_deployment(&self, service: &str) -> Result<Option<(String, String)>> {
        let input = json!({"serviceId": service, "environmentId": self.cfg.environment_id});
        let data = self.api.call(LATEST, json!({"input": input})).await?;
        let node = &data["deployments"]["edges"][0]["node"];
        Ok(match (node["id"].as_str(), node["status"].as_str()) {
            (Some(id), Some(status)) => Some((id.to_owned(), status.to_owned())),
            _ => None,
        })
    }

    async fn endpoint_of(&self, service: &str) -> Result<String> {
        if let Some(found) = self.endpoints.lock().unwrap().get(service) {
            return Ok(found.clone());
        }
        let vars = self
            .api
            .call(
                VARIABLES,
                json!({"p": self.cfg.project_id, "e": self.cfg.environment_id, "s": service}),
            )
            .await?;
        let vars = &vars["variables"];
        let domain = vars["RAILWAY_PRIVATE_DOMAIN"].as_str().ok_or_else(|| {
            RuntimeError::Internal(format!("railway service {service} has no private domain"))
        })?;
        let port = vars[PORT_VAR].as_str().ok_or_else(|| {
            RuntimeError::Internal(format!("railway service {service} has no {PORT_VAR}"))
        })?;
        let endpoint = format!("http://{domain}:{port}");
        self.endpoints
            .lock()
            .unwrap()
            .insert(service.to_owned(), endpoint.clone());
        Ok(endpoint)
    }

    fn forget(&self, id: &ContainerId) {
        self.statuses.lock().unwrap().remove(id);
    }

    async fn update_instance(&self, service: &str, input: Value) -> Result<()> {
        self.api
            .call(
                UPDATE_INSTANCE,
                json!({"s": service, "e": self.cfg.environment_id, "input": input}),
            )
            .await
            .map(drop)
    }

    async fn redeploy(&self, service: &str) -> Result<()> {
        self.api
            .call(DEPLOY, json!({"s": service, "e": self.cfg.environment_id}))
            .await
            .map(drop)
    }
}

#[async_trait]
impl ContainerRuntime for RailwayRuntime {
    async fn deploy(&self, spec: &DeploymentSpec) -> Result<DeploymentStatus> {
        spec.validate()?;
        let port = spec.ports[0].to_string();
        let mut variables: HashMap<String, String> = spec.env_vars.clone();
        variables.insert(PORT_VAR.into(), port.clone());
        variables.insert("PORT".into(), port);
        let credentials = spec
            .image_pull_credential_seed
            .as_ref()
            .map(|(username, token, _registry)| json!({"username": username, "password": token}));
        let replicas = spec.min_replicas.max(1);
        let id = &spec.container_id;
        self.forget(id);

        match self.find(id).await? {
            None => {
                let mut input = json!({
                    "projectId": self.cfg.project_id,
                    "environmentId": self.cfg.environment_id,
                    "name": self.service_name(id),
                    "source": {"image": spec.image},
                    "variables": variables,
                });
                if let Some(credentials) = credentials {
                    input["registryCredentials"] = credentials;
                }
                let data = self.api.call(CREATE, json!({"input": input})).await?;
                let service = data["serviceCreate"]["id"]
                    .as_str()
                    .ok_or_else(|| RuntimeError::Internal("serviceCreate returned no id".into()))?
                    .to_owned();
                self.services
                    .lock()
                    .unwrap()
                    .insert(self.service_name(id), service.clone());
                if replicas > 1 {
                    self.update_instance(&service, json!({"numReplicas": replicas}))
                        .await?;
                }
                // Started explicitly: Railway does not reliably deploy a service created with
                // an image source (measured 2026-12-08: `paper` was created with its image and
                // had no deployment at all). Were one already started, this one replaces it.
                self.redeploy(&service).await?;
            }
            Some(service) => {
                let input = json!({
                    "projectId": self.cfg.project_id,
                    "environmentId": self.cfg.environment_id,
                    "serviceId": service,
                    "variables": variables,
                    // Deploy is authoritative for the environment, as on every other backend.
                    "replace": true,
                    "skipDeploys": true,
                });
                self.api.call(UPSERT_VARS, json!({"input": input})).await?;
                let mut update = json!({"source": {"image": spec.image}, "numReplicas": replicas});
                if let Some(credentials) = credentials {
                    update["registryCredentials"] = credentials;
                }
                self.update_instance(&service, update).await?;
                self.redeploy(&service).await?;
            }
        }
        Ok(status_of(
            id,
            RuntimeState::Pending,
            None,
            Some("railway deployment started".into()),
        ))
    }

    async fn destroy(&self, container_id: &ContainerId) -> Result<()> {
        self.forget(container_id);
        let Some(service) = self.find(container_id).await? else {
            return Ok(());
        };
        self.api
            .call(DELETE, json!({"id": service, "e": self.cfg.environment_id}))
            .await?;
        self.services
            .lock()
            .unwrap()
            .remove(&self.service_name(container_id));
        self.endpoints.lock().unwrap().remove(&service);
        Ok(())
    }

    async fn scale(&self, container_id: &ContainerId, replicas: u32) -> Result<()> {
        let service = self
            .find(container_id)
            .await?
            .ok_or_else(|| RuntimeError::ContainerNotFound(container_id.clone()))?;
        self.forget(container_id);
        if replicas == 0 {
            if let Some((deployment, _)) = self.latest_deployment(&service).await? {
                self.api.call(REMOVE, json!({"id": deployment})).await?;
            }
            return Ok(());
        }
        self.update_instance(&service, json!({"numReplicas": replicas}))
            .await?;
        self.redeploy(&service).await
    }

    async fn restart(&self, container_id: &ContainerId) -> Result<()> {
        let service = self
            .find(container_id)
            .await?
            .ok_or_else(|| RuntimeError::ContainerNotFound(container_id.clone()))?;
        self.forget(container_id);
        let (deployment, _) = self
            .latest_deployment(&service)
            .await?
            .ok_or_else(|| RuntimeError::ContainerNotFound(container_id.clone()))?;
        self.api
            .call(RESTART, json!({"id": deployment}))
            .await
            .map(drop)
    }

    async fn status(&self, container_id: &ContainerId) -> Result<DeploymentStatus> {
        if let Some((at, status)) = self.statuses.lock().unwrap().get(container_id)
            && at.elapsed() < self.cfg.status_ttl
        {
            return Ok(status.clone());
        }
        let status = match self.find(container_id).await? {
            None => status_of(
                container_id,
                RuntimeState::Unknown,
                None,
                Some("no railway service".into()),
            ),
            Some(service) => match self.latest_deployment(&service).await? {
                None => status_of(
                    container_id,
                    RuntimeState::Pending,
                    None,
                    Some("no deployment yet".into()),
                ),
                Some((_, railway)) => {
                    let state = map_status(&railway);
                    let endpoint = if state == RuntimeState::Running {
                        Some(self.endpoint_of(&service).await?)
                    } else {
                        None
                    };
                    status_of(
                        container_id,
                        state,
                        endpoint,
                        Some(format!("railway: {railway}")),
                    )
                }
            },
        };
        self.statuses
            .lock()
            .unwrap()
            .insert(container_id.clone(), (Instant::now(), status.clone()));
        Ok(status)
    }

    async fn list(&self) -> Result<Vec<DeploymentStatus>> {
        let mut out = Vec::new();
        for name in self.all_services().await?.keys() {
            if let Some(id) = name.strip_prefix(&self.cfg.service_prefix) {
                out.push(self.status(&ContainerId::from(id)).await?);
            }
        }
        Ok(out)
    }

    async fn endpoint(&self, container_id: &ContainerId) -> Result<String> {
        let service = self
            .find(container_id)
            .await?
            .ok_or_else(|| RuntimeError::ContainerNotFound(container_id.clone()))?;
        self.endpoint_of(&service).await
    }

    async fn logs(&self, container_id: &ContainerId, tail: u32) -> Result<Vec<String>> {
        let service = self
            .find(container_id)
            .await?
            .ok_or_else(|| RuntimeError::ContainerNotFound(container_id.clone()))?;
        let Some((deployment, _)) = self.latest_deployment(&service).await? else {
            return Ok(Vec::new());
        };
        let data = self
            .api
            .call(
                LOGS,
                json!({"id": deployment, "n": tail.min(MAX_LOG_LINES)}),
            )
            .await?;
        Ok(data["deploymentLogs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| l["message"].as_str().map(str::to_owned))
            .collect())
    }

    async fn build(&self, _tar_context: &[u8], _image_tag: &str) -> Result<BuildReport> {
        Err(RuntimeError::Unsupported(
            "the railway runtime deploys images and builds none: push the image to the \
             registry (`nasiko deploy` builds and pushes) and deploy that"
                .into(),
        ))
    }
}

#[cfg(test)]
#[path = "railway_tests.rs"]
mod tests;
