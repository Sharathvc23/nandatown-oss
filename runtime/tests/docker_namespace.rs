//! Live ownership and persistence qualification. Run explicitly with --ignored.
#![cfg(feature = "docker")]

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::panic::AssertUnwindSafe;

use futures_util::{FutureExt, TryStreamExt};
use nasiko_runtime::{
    ContainerId, DockerResourceNamespace, DockerRuntimeConfig, DockerSandboxProvider, RuntimeError,
    SandboxKey, SandboxProvider, SandboxSpec, SandboxState, SandboxTransport, TransportKind,
    WorkspaceRef,
};
use uuid::Uuid;

const BUSYBOX: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
const REDIS: &str = "docker.io/library/redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe";

fn config(name: String) -> DockerRuntimeConfig {
    DockerRuntimeConfig {
        resource_namespace: Some(DockerResourceNamespace::new(name).unwrap()),
        agent_memory_init_image: BUSYBOX.to_owned(),
        // A cold image/volume create on a shared build host can exceed the production
        // default. This bounds the qualification without treating timeouts as success.
        operation_timeout: std::time::Duration::from_secs(120),
        ..Default::default()
    }
}

fn spec(key: SandboxKey, owner: Uuid, factors: &str) -> SandboxSpec {
    SandboxSpec {
        key,
        image: BUSYBOX.to_owned(),
        command: vec![
            "sh".into(),
            "-c".into(),
            format!(
                "set -e; if ! test -f /workspace/result; then echo $(({factors})) > /workspace/result; fi; exec httpd -f -p 8000 -h /workspace"
            ),
        ],
        env: HashMap::new(),
        resources: None,
        workspace: Some(WorkspaceRef {
            owner_id: owner,
            container_id: ContainerId::new("shared-agent"),
        }),
        runtime_class: None,
        ports: vec![8000],
        transport: TransportKind::Http,
        image_pull_secret: None,
    }
}

fn artifact(transport: SandboxTransport) -> String {
    let SandboxTransport::Http { url } = transport else {
        panic!("expected HTTP transport")
    };
    let address = url.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    write!(stream, "GET /result HTTP/1.0\r\nHost: localhost\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.0 200") || response.starts_with("HTTP/1.1 200"));
    response.split_once("\r\n\r\n").unwrap().1.trim().to_owned()
}

#[tokio::test]
#[ignore = "requires a live Docker daemon; no mock or silent environment skip"]
async fn namespaces_survive_reconnect_and_refuse_foreign_handles() {
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    client
        .ping()
        .await
        .expect("Docker is required for this qualification");
    let run = Uuid::new_v4().simple().to_string();
    let config_a = config(format!("a-{}", &run[..16]));
    let config_b = config(format!("b-{}", &run[..16]));
    let a = DockerSandboxProvider::new(client.clone(), config_a.clone(), None);
    let b = DockerSandboxProvider::new(client.clone(), config_b, None);
    let key = SandboxKey::Session {
        session_id: Uuid::new_v4(),
    };
    let owner = Uuid::new_v4();
    let spec_a = spec(key.clone(), owner, "19*21");
    let spec_b = spec(key, owner, "7*11");
    let mut handles = Vec::new();
    let mut volumes = HashSet::new();
    let outcome = AssertUnwindSafe(async {
        let handle_a = a.acquire(&spec_a).await.unwrap();
        handles.push((true, handle_a.clone()));
        let handle_b = b.acquire(&spec_b).await.unwrap();
        handles.push((false, handle_b.clone()));
        assert_ne!(handle_a.backend_ref, handle_b.backend_ref);
        for handle in [&handle_a, &handle_b] {
            let inspected = client
                .inspect_container(&handle.backend_ref, None)
                .await
                .unwrap();
            for mount in inspected.mounts.unwrap_or_default() {
                if let Some(name) = mount.name {
                    volumes.insert(name);
                }
            }
        }
        assert_eq!(artifact(a.attach(&handle_a).await.unwrap()), "399");
        assert_eq!(artifact(b.attach(&handle_b).await.unwrap()), "77");
        assert_eq!(a.list().await.unwrap().len(), 1);
        assert_eq!(b.list().await.unwrap().len(), 1);
        assert!(matches!(
            a.release(&handle_b).await,
            Err(RuntimeError::InvalidSpec(_))
        ));
        assert!(matches!(
            b.suspend(&handle_a).await,
            Err(RuntimeError::InvalidSpec(_))
        ));
        assert_eq!(b.status(&handle_b).await.unwrap(), SandboxState::Running);

        // Reconstruct the provider without its previous in-memory state. Acquiring the
        // same key converges on the existing resource after an unknown create outcome.
        let reconnected = DockerSandboxProvider::new(client.clone(), config_a, None);
        let recovered = reconnected.acquire(&spec_a).await.unwrap();
        assert_eq!(recovered.backend_ref, handle_a.backend_ref);
        assert_eq!(reconnected.list().await.unwrap().len(), 1);
        reconnected.suspend(&recovered).await.unwrap();
        assert_eq!(
            reconnected.status(&recovered).await.unwrap(),
            SandboxState::Suspended
        );
        let resumed = reconnected.acquire(&spec_a).await.unwrap();
        assert_eq!(artifact(reconnected.attach(&resumed).await.unwrap()), "399");
        reconnected.release(&resumed).await.unwrap();
        let recreated = reconnected.acquire(&spec_a).await.unwrap();
        assert_eq!(
            artifact(reconnected.attach(&recreated).await.unwrap()),
            "399"
        );
        assert_eq!(artifact(b.attach(&handle_b).await.unwrap()), "77");
    })
    .catch_unwind()
    .await;
    for (is_a, handle) in handles {
        let provider = if is_a { &a } else { &b };
        provider
            .release(&handle)
            .await
            .expect("remove only the test's owned sandbox");
    }
    for volume in volumes {
        // Scratch has already been removed by release; workspace volumes are test-only.
        match client.remove_volume(&volume, None).await {
            Ok(()) => {}
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            Err(error) => panic!("could not remove test volume: {error}"),
        }
    }
    if let Err(error) = outcome {
        std::panic::resume_unwind(error);
    }
}

fn exec(container: &str, command: &[&str]) -> String {
    let output = std::process::Command::new("docker")
        .arg("exec")
        .arg(container)
        .args(command)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "test container command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[tokio::test]
#[ignore = "requires a live Docker daemon; no mock or silent environment skip"]
async fn resident_discovery_mutations_memory_and_stats_stay_in_scope() {
    use nasiko_runtime::{
        ContainerRuntime, DeploymentSpec, DockerRuntime, DockerStatsProvider,
        ResourceStatsProvider, RuntimeState,
    };
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let run = Uuid::new_v4().simple().to_string();
    let cfg_a = config(format!("resident-a-{}", &run[..12]));
    let cfg_b = config(format!("resident-b-{}", &run[..12]));
    let stats = DockerStatsProvider::new(client.clone())
        .with_resource_namespace(cfg_a.resource_namespace.clone());
    let a = DockerRuntime::new(cfg_a.clone()).await.unwrap();
    let b = DockerRuntime::new(cfg_b).await.unwrap();
    let id = ContainerId::new("identical-logical-id");
    let spec = DeploymentSpec {
        container_id: id.clone(),
        name: "resident".into(),
        image: REDIS.into(),
        min_replicas: 1,
        max_replicas: 1,
        replica_target: None,
        env_vars: HashMap::new(),
        ports: vec![6379],
        resources: None,
        image_pull_secret_name: None,
        image_pull_credential_seed: None,
        harden: false,
        network_override: None,
        workload_kind: Default::default(),
        writable: true,
        writable_path: None,
        owner_id: Uuid::new_v4(),
        force_pull: false,
        parkable: false,
        overrides: Default::default(),
    };
    let mut volumes = HashSet::new();
    let outcome = AssertUnwindSafe(async {
        a.deploy(&spec).await.unwrap();
        b.deploy(&spec).await.unwrap();
        let first_a = a.list_instances().await.unwrap();
        let first_b = b.list_instances().await.unwrap();
        assert_eq!(first_a.len(), 1);
        assert_eq!(first_b.len(), 1);
        let instance_a = &first_a[0].instance_key;
        let instance_b = &first_b[0].instance_key;
        assert_ne!(instance_a, instance_b);
        for instance in [instance_a, instance_b] {
            let inspected = client.inspect_container(instance, None).await.unwrap();
            for mount in inspected.mounts.unwrap_or_default() {
                if let Some(name) = mount.name {
                    volumes.insert(name);
                }
            }
        }
        exec(
            instance_a,
            &["sh", "-c", "echo $((19*21)) > /workspace/result"],
        );
        exec(
            instance_b,
            &["sh", "-c", "echo $((7*11)) > /workspace/result"],
        );
        assert_eq!(exec(instance_a, &["cat", "/workspace/result"]), "399");
        assert_eq!(exec(instance_b, &["cat", "/workspace/result"]), "77");
        assert_eq!(a.list().await.unwrap().len(), 1);
        assert_eq!(b.list().await.unwrap().len(), 1);
        assert!(matches!(
            a.destroy(&ContainerId::new(instance_b)).await,
            Err(RuntimeError::InvalidSpec(_))
        ));
        assert_eq!(b.status(&id).await.unwrap().state, RuntimeState::Running);
        let samples = stats.platform_stats().await.unwrap();
        assert_eq!(
            samples.containers.len(),
            1,
            "foreign containers must not appear in scoped diagnostics"
        );
        assert_eq!(
            stats.agent_stats(id.as_str()).await.unwrap().unwrap().name,
            samples.containers[0].name
        );

        // Exercise the actual workspace reader with identical logical paths.
        let workspace = WorkspaceRef {
            owner_id: spec.owner_id,
            container_id: id.clone(),
        };
        for (runtime, expected) in [(&a, "399\n"), (&b, "77\n")] {
            let file = runtime
                .read_workspace_file(&workspace, "result")
                .await
                .unwrap();
            assert_eq!(file.size, expected.len() as u64);
            let chunks: Vec<_> = file.stream.try_collect().await.unwrap();
            let bytes: Vec<u8> = chunks
                .iter()
                .flat_map(|chunk| chunk.iter().copied())
                .collect();
            assert_eq!(String::from_utf8(bytes).unwrap(), expected);
        }

        let recovered = DockerRuntime::new(cfg_a).await.unwrap();
        recovered.deploy(&spec).await.unwrap();
        assert_eq!(
            recovered.list_instances().await.unwrap()[0].instance_key,
            *instance_a
        );
        recovered.scale(&id, 0).await.unwrap();
        recovered.scale(&id, 1).await.unwrap();
        assert_eq!(exec(instance_a, &["cat", "/workspace/result"]), "399");
        recovered.destroy(&id).await.unwrap();
        recovered.deploy(&spec).await.unwrap();
        let recreated = recovered.list_instances().await.unwrap();
        assert_eq!(recreated.len(), 1);
        assert_eq!(
            exec(&recreated[0].instance_key, &["cat", "/workspace/result"]),
            "399"
        );
        assert_eq!(exec(instance_b, &["cat", "/workspace/result"]), "77");
    })
    .catch_unwind()
    .await;
    a.destroy(&id).await.unwrap();
    b.destroy(&id).await.unwrap();
    for volume in volumes {
        let helpers = client
            .list_containers(Some(bollard::container::ListContainersOptions::<String> {
                all: true,
                filters: HashMap::from([("volume".into(), vec![volume.clone()])]),
                ..Default::default()
            }))
            .await
            .unwrap();
        for helper in helpers {
            if helper
                .names
                .as_ref()
                .is_some_and(|names| names.iter().all(|name| name.starts_with("/nasiko-ns-")))
            {
                client
                    .remove_container(
                        &helper.id.unwrap(),
                        Some(bollard::container::RemoveContainerOptions {
                            force: true,
                            ..Default::default()
                        }),
                    )
                    .await
                    .unwrap();
            }
        }
        client.remove_volume(&volume, None).await.unwrap();
    }
    if let Err(error) = outcome {
        std::panic::resume_unwind(error);
    }
}

#[tokio::test]
#[ignore = "requires a live Docker daemon; no mock or silent environment skip"]
async fn batch_cleanup_cannot_remove_a_foreign_job_with_the_same_label() {
    use nasiko_runtime::{
        BatchJob, BatchLimits, BatchNetwork, BatchRunner, DockerBatchConfig, DockerBatchRunner,
        DockerRuntime,
    };
    use std::time::Duration;
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    // BatchRunner consumes already prepared images. A clean runner must not
    // depend on a concurrent sandbox test pulling this image first.
    client
        .create_image(
            Some(bollard::image::CreateImageOptions {
                from_image: BUSYBOX,
                ..Default::default()
            }),
            None,
            None,
        )
        .try_collect::<Vec<_>>()
        .await
        .expect("prepare the pinned batch image on a clean Docker host");
    let run = Uuid::new_v4().simple().to_string();
    let label = format!("namespace-cleanup-{run}");
    let a = DockerBatchRunner::new(
        DockerRuntime::new(config(format!("batch-a-{}", &run[..12])))
            .await
            .unwrap(),
        DockerBatchConfig::default(),
    );
    let b = DockerBatchRunner::new(
        DockerRuntime::new(config(format!("batch-b-{}", &run[..12])))
            .await
            .unwrap(),
        DockerBatchConfig::default(),
    );
    let job = BatchJob {
        name: "same-job".into(),
        image: BUSYBOX.into(),
        command: vec![
            "sh".into(),
            "-c".into(),
            "sleep 3; echo $((19*21)) > /eval/out/result".into(),
        ],
        env: vec![],
        inputs: vec![],
        collect_outputs: true,
        network: BatchNetwork::None,
        limits: BatchLimits {
            wall: Duration::from_secs(30),
            cpus: 0.25,
            memory_mib: 64,
            pids: 32,
            disk_mib: 32,
        },
        label: label.clone(),
        before_stop: None,
    };
    let pending = tokio::spawn(async move { b.run(job).await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let running = client
            .list_containers(Some(bollard::container::ListContainersOptions::<String> {
                filters: HashMap::from([(
                    "label".into(),
                    vec![format!("{}={label}", nasiko_runtime::BATCH_LABEL)],
                )]),
                ..Default::default()
            }))
            .await
            .unwrap();
        if !running.is_empty() {
            break;
        }
        if pending.is_finished() {
            panic!(
                "foreign batch ended before observation: {:?}",
                pending.await.unwrap()
            );
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "foreign batch job never became live"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let removed = a.cleanup(Some(&label)).await.unwrap();
    let result = pending.await.unwrap();
    assert_eq!(removed, 0, "cleanup removed another namespace's live job");
    let result = result.unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.output_text("result").as_deref(), Some("399\n"));
}
