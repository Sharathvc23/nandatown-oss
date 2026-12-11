# Docker resource namespaces

Set `DOCKER_RESOURCE_NAMESPACE` to a distinct value for each control plane sharing a Docker daemon. Values contain 1–32 lowercase ASCII letters, digits or internal hyphens. Invalid values refuse the affected Docker provider; they never fall back to legacy scope. A non-UTF-8 environment value fails configuration loading before provider construction.

The setting scopes resident container names and discovery, sandbox references and discovery, persistent agent-memory volumes, scratch volumes, memory initializers, workspace readers, batch cleanup and container diagnostics. Names encode the namespace as hexadecimal bytes so prefix-shaped names cannot overlap. The logical agent/session IDs and A2A payloads do not change.

Sandbox operations verify provider kind, logical key and exact backend reference before contacting Docker. Passing a reference from another namespace, another provider or another key fails with `InvalidSpec`. Reconstructing a provider with the same configuration and acquiring an existing key converges on the same container. Suspend preserves workspace and scratch. Release removes the container and scratch; the persistent workspace remains.

Unset configuration preserves existing Docker names and memory-volume names. Enabling or changing a namespace selects a new resource scope: it does not discover, adopt or migrate old containers and volumes. Stop old workloads and explicitly migrate their data before changing a running deployment. Keep control-plane databases, credentials, MCP networks and Compose projects separate as well. For scoped diagnostics, use a Compose project name equal to the namespace.

This is resource ownership within a trusted host. It does not protect against an administrator with Docker access, a compromised control plane with the daemon socket, or the shared host kernel. Host-level resource totals still describe the physical host.

Validation:

```sh
cargo test --locked -p nasiko-runtime --lib --tests
cargo test --locked -p nasiko-runtime --test docker_namespace -- --ignored
cargo test --locked -p nasiko-runtime --test docker_recovery -- --ignored
```

The three live tests use two scopes with identical logical agent, owner and session IDs. They execute arithmetic in real containers, read separate artifacts over HTTP and the workspace API, reconstruct providers, park/resume/recreate workloads, attempt foreign-handle mutations and run cleanup against a foreign batch job carrying the same label. Required Docker qualification must be run explicitly; default ignored tests are not deployment evidence.

The two recovery tests forward real Docker requests through an owner-only Unix socket (0600 inside a 0700 directory), with a namespace configured and unset. After Docker confirms container creation, the proxy discards that response and cuts further connectivity, including rollback. A fresh provider must discover exactly one container for the logical key, preserve its Docker ID, start it and execute arithmetic over HTTP. This proves provider reconciliation after an unknown create outcome; it does not prove server database recovery, host replacement or Railway execution support.

Sandbox readiness checks TCP availability. The HTTP fixtures additionally wait up to ten seconds for an application response; an empty/reset startup connection is retried, while a wrong HTTP status or arithmetic result fails immediately.
