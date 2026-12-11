//! Real daemon fault injection: lose the create response and the cleanup connection.
#![cfg(all(feature = "docker", unix))]

use std::collections::HashMap;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use futures_util::{FutureExt, TryStreamExt};
use nasiko_runtime::{
    DockerResourceNamespace, DockerRuntimeConfig, DockerSandboxProvider, SandboxKey,
    SandboxProvider, SandboxSpec, SandboxState, TransportKind,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use uuid::Uuid;

#[path = "support/http.rs"]
mod http;

const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

/// A test-only, owner-accessible proxy. It forwards actual Docker requests to the local
/// Unix socket, then cuts all connectivity once Docker confirms a sandbox create.
struct BlackoutProxy {
    path: PathBuf,
    directory: PathBuf,
    tripped: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for BlackoutProxy {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.directory);
    }
}

impl BlackoutProxy {
    async fn start() -> Self {
        // Do not make a privileged Docker socket accessible to other local
        // users through an unauthenticated TCP port, even during a short test.
        let directory = std::env::temp_dir().join(format!("nasiko-recovery-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let path = directory.join("proxy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tripped = Arc::new(AtomicBool::new(false));
        let state = tripped.clone();
        let socket = match std::env::var("DOCKER_HOST") {
            Ok(host) => host
                .strip_prefix("unix://")
                .expect("fault qualification requires a local Unix Docker socket")
                .to_owned(),
            Err(_) => "/var/run/docker.sock".to_owned(),
        };
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (stream, _) = accepted.unwrap();
                        if state.load(Ordering::SeqCst) {
                            drop(stream);
                            continue;
                        }
                        let state = state.clone();
                        let socket = socket.clone();
                        connections.spawn(async move {
                            // A closed client during blackout is intentional. Assertions in
                            // the test distinguish an injected fault from a broken proxy.
                            let _ = forward(stream, &socket, state).await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            path,
            directory,
            tripped,
            task,
        }
    }
}

async fn header(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == 64 * 1024 {
            return Err(std::io::Error::other("test proxy header limit"));
        }
        bytes.push(stream.read_u8().await?);
    }
    Ok(bytes)
}

async fn forward(
    mut client: UnixStream,
    socket: &str,
    tripped: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let raw = header(&mut client).await?;
    let text = std::str::from_utf8(&raw).map_err(std::io::Error::other)?;
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap();
    let lose_response = request.starts_with("POST ")
        && request.contains("/containers/create?")
        && request.contains("-sbx-");
    let mut forwarded = format!("{request}\r\n");
    let mut length = 0usize;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| std::io::Error::other("invalid header"))?;
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().map_err(std::io::Error::other)?;
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(std::io::Error::other(
                "test proxy requires bounded request bodies",
            ));
        }
        if !name.eq_ignore_ascii_case("connection") {
            forwarded.push_str(line);
            forwarded.push_str("\r\n");
        }
    }
    if length > 1024 * 1024 {
        return Err(std::io::Error::other("test proxy body limit"));
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    let mut body = vec![0; length];
    client.read_exact(&mut body).await?;
    let mut daemon = UnixStream::connect(socket).await?;
    daemon.write_all(forwarded.as_bytes()).await?;
    daemon.write_all(&body).await?;
    let response = header(&mut daemon).await?;
    if lose_response && response.starts_with(b"HTTP/1.1 201 ") {
        tripped.store(true, Ordering::SeqCst);
        return Ok(()); // Drop the confirmed response and block rollback/retry connections.
    }
    client.write_all(&response).await?;
    tokio::io::copy(&mut daemon, &mut client).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a live Unix Docker daemon; intentionally interrupts provisioning connectivity"]
async fn reconnect_after_lost_create_response_adopts_exactly_one_owned_sandbox() {
    let run = Uuid::new_v4().simple().to_string();
    qualify_recovery(Some(
        DockerResourceNamespace::new(format!("recovery-{}", &run[..16])).unwrap(),
    ))
    .await;
}

#[tokio::test]
#[ignore = "requires a live Unix Docker daemon; qualifies unchanged legacy naming and recovery"]
async fn unset_namespace_preserves_legacy_sandbox_recovery() {
    qualify_recovery(None).await;
}

async fn qualify_recovery(namespace: Option<DockerResourceNamespace>) {
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    if client.inspect_image(IMAGE).await.is_err() {
        client
            .create_image(
                Some(bollard::image::CreateImageOptions {
                    from_image: IMAGE,
                    ..Default::default()
                }),
                None,
                None,
            )
            .try_collect::<Vec<_>>()
            .await
            .unwrap();
    }
    let legacy = namespace.is_none();
    let config = DockerRuntimeConfig {
        resource_namespace: namespace,
        operation_timeout: Duration::from_secs(30),
        ..Default::default()
    };
    let spec = SandboxSpec {
        key: SandboxKey::Agent { agent_id: Uuid::new_v4() },
        image: IMAGE.to_owned(),
        command: vec!["sh".into(), "-c".into(),
            "mkdir -p /tmp/result; echo $((19*21)) > /tmp/result/answer; exec httpd -f -p 8000 -h /tmp/result".into()],
        env: HashMap::new(), resources: None, workspace: None, runtime_class: None,
        ports: vec![8000], transport: TransportKind::Http, image_pull_secret: None,
    };
    let proxy = BlackoutProxy::start().await;
    assert_eq!(
        std::fs::metadata(&proxy.directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    assert_eq!(
        std::fs::metadata(&proxy.path).unwrap().permissions().mode() & 0o077,
        0
    );
    let connection = bollard::Docker::connect_with_unix(
        proxy.path.to_str().unwrap(),
        5,
        bollard::API_DEFAULT_VERSION,
    )
    .unwrap();
    let interrupted = DockerSandboxProvider::new(connection, config.clone(), None);
    let recovered = DockerSandboxProvider::new(client.clone(), config, None);
    let outcome = AssertUnwindSafe(async {
        assert!(interrupted.acquire(&spec).await.is_err());
        assert!(
            proxy.tripped.load(Ordering::SeqCst),
            "Docker did not confirm the intercepted creation"
        );
        let survivors: Vec<_> = recovered
            .list()
            .await
            .unwrap()
            .into_iter()
            .filter(|sandbox| sandbox.handle.key == spec.key)
            .collect();
        assert_eq!(
            survivors.len(),
            1,
            "confirmed create must survive the disconnected rollback"
        );
        let reference = survivors[0].handle.backend_ref.clone();
        let before = client
            .inspect_container(&reference, None)
            .await
            .unwrap()
            .id
            .unwrap();
        let handle = recovered.acquire(&spec).await.unwrap();
        assert_eq!(handle.backend_ref, reference);
        if legacy {
            assert_eq!(
                handle.backend_ref,
                format!("nasiko-sbx-{}", spec.key.name())
            );
        }
        assert_eq!(
            recovered.status(&handle).await.unwrap(),
            SandboxState::Running
        );
        let after = client
            .inspect_container(&reference, None)
            .await
            .unwrap()
            .id
            .unwrap();
        assert_eq!(
            before, after,
            "recovery must start the existing container, not replace it"
        );
        assert_eq!(recovered.acquire(&spec).await.unwrap(), handle);
        assert_eq!(
            recovered
                .list()
                .await
                .unwrap()
                .iter()
                .filter(|sandbox| sandbox.handle.key == spec.key)
                .count(),
            1
        );
        let nasiko_runtime::SandboxTransport::Http { url } =
            recovered.attach(&handle).await.unwrap()
        else {
            panic!("expected HTTP service");
        };
        assert_eq!(http::artifact(&url, "/answer").await, "399");
    })
    .catch_unwind()
    .await;
    drop(proxy);
    for sandbox in recovered.list().await.unwrap() {
        if sandbox.handle.key == spec.key {
            recovered.release(&sandbox.handle).await.unwrap();
        }
    }
    if let Err(error) = outcome {
        std::panic::resume_unwind(error);
    }
}
