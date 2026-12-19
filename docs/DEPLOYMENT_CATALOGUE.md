# Ad-hoc deployment acknowledgement

For a registered agent, `POST /api/containers` acknowledges a successful runtime
deployment with `201` only after its existing catalogue update has committed
exactly one row. The update retains the originally authorized agent UUID and
records its effective writable flag/path, deployed image and endpoint before
optional card enrichment proceeds asynchronously. Unregistered ad-hoc images
retain their existing success behavior. No configuration or migration is added.

If that catalogue write fails or affects no rows, the response is `503` with
`error: "deployment_catalog_persistence_unconfirmed"`,
`reconciliation_required: true` and the registered `agent_id`. The runtime may
already have deployed the workload. Reconcile its observed state and catalogue
before retrying; this response does not authorize a second deployment. No
compensating provider call is introduced.

Qualification uses the existing HTTP test server, signed native test identity,
real disposable Postgres/Redis/S3 and FakeRuntime:

```sh
cargo +1.94.1 test --locked -p nasiko-server --test writable_deploy -- --test-threads=1
```

The five tests preserve ordinary and unregistered-image success, refuse a SQL
error and zero-row update, and hold the post-deployment database commit to
prove that `201` waits for it. The original pinned code passed two and failed
three; the repaired source passed all five locally. The dedicated CI workflow
runs those tests for PRs targeting the deployed `fix/mcp-routing-headers`
branch. CI results must be checked on the published head before merging.

These tests do not establish real Docker workload recovery, atomicity across
Docker and Postgres, or ordering of concurrent direct-administrator deployments.
Deployment-history tracking and Agent Card enrichment remain asynchronous.
