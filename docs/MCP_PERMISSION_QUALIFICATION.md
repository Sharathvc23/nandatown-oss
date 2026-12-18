# MCP permission round-trip qualification

`server/tests/mcp_e2e_agent_flow.rs` drives a registered HTTP backend through the
real gateway with an agent credential and a live flow. It checks that an allowed
tool reaches the backend exactly once and a blocked tool never reaches it.

The fixture explicitly selects the eager manifest (`mcp_tool_search_mode=none`),
because it asserts that `tools/list` contains the allowed tool itself. The
production default uses search/discovery tools instead. The separate
`mcp_system_connector` test
`nasiko_call_tool_runs_a_found_system_tool_identically_to_the_direct_call`
checks that default search/call path.

Registering a connector or assigning tool rules does not enable it for an
agent. The round trip performs the owner's connector-enable HTTP operation
before applying its per-tool block. The access-default tests separately require
registration and tool rules to leave an agent's connector disabled.

The loopback backend requires the test-only `MCP_ALLOW_PRIVATE_URLS` setting for
registration, listing and dispatch. A scoped guard restores the prior value
after the serialized test, including on panic. Runtime private-network policy,
default search mode and permission decisions are unchanged.

With isolated Postgres, Redis and S3 test endpoints configured:

```sh
cargo test --locked -p nasiko-server --test mcp_e2e_agent_flow --test mcp_agent_access_defaults --test mcp_gateway_auth -- --test-threads=1
cargo test --locked -p nasiko-server --test mcp_system_connector --test mcp_tool_call_error_billing -- --test-threads=1
```

These tests use a controlled HTTP backend and the existing test workload runtime.
They qualify gateway wiring and permission behavior; they do not establish
deployment, paid-provider, or complete MCP SDK interoperability guarantees.

This qualification is carried by Nandatown. Keep the explicit setup and
allow/deny assertions when syncing inherited gateway code into this fork.

## Full-suite fixture follow-up

The default non-ignored workspace run on immutable contribution snapshot
`da760bec19c178d8a7ad01a8083697c5f2243639` completed with 7,636 passed,
100 failed and 159 upstream-ignored tests. It is not a full-stack pass. This
follow-up repairs confirmed fixture assumptions without changing runtime code:

- The 22-case permissions matrix explicitly requests the expanded manifest,
  enables a connector before testing its tool rules, and keeps its loopback
  allowance scoped through dispatch. Default deny still hides every tool from
  that connector and makes zero backend calls; native builtins remain visible.
- Search savings accounts for the native connection builtin alongside the three
  existing meta tools, while retaining the exact savings-row assertions.
- The system-connector manifest includes its two bare synced tools and the
  native connection builtin, with an exact name-set assertion.
- Billing fixtures enable their connector through the owner HTTP endpoint and
  keep a scoped loopback allowance through dispatch. Their one-backend-call and
  failure/success accounting assertions remain required.
- Application test pools allow four connections: lifecycle routes hold a
  transaction while another native helper queries the pool. A one-connection
  fixture starves itself until its acquire timeout. Admin pools remain at one.
- Routing fixtures insert the real user their test credential names before
  asserting request/routing outcomes. This does not bypass authentication.
- Hours fixtures choose PostgreSQL's microsecond timestamp precision before
  insertion, preserving strict equality assertions.
- MAF flow-guard fixtures reuse the configured Redis fixture URL instead of
  reaching an unrelated hardcoded localhost port.
- Streamed dispatch fixtures consume the response before asserting the wake and
  additionally reject an error frame.
- Approval mocks use the actual `/v1/chat/completions` path. Their required call,
  pause/resume and result assertions remain in place.

`.github/workflows/nanda-native-qualification.yml` runs these native fixtures
with pinned loopback services, no model credentials and no ignored-test override.
For the local command above, include `--test mcp_permissions_v2`; the separate
savings command is:

```sh
cargo test --locked -p nasiko-mcp-gateway --test tool_search_savings -- --test-threads=1
```

A proper full workspace harness also supplies `TEST_PG_ADMIN_URL` and
`MAF_WORKER_TEST_REDIS_URL` explicitly and migrates the database named by
`DATABASE_URL`. The standard server harness creates its own migrated scratch
DBs; some unit tests instead use that shared base database. The cold-store test
also requires its declared S3 bucket. Correcting those setup requirements does
not erase the failed raw run or establish that other failed targets pass.

Local follow-up validation on 2026-12-17: the seven server fixture suites passed
111 tests (3 existing model-dependent cases ignored); the two MAF seam suites
and worker suite passed 25; search savings passed 3. The earlier standalone
MCP round-trip/access-default run also passed 4. Runtime, permission, signing and
wire-format implementation were unchanged by this fixture follow-up. Exact-head
CI and the combined contribution stack remain separate checks.

The later combined snapshot `245128c5603d50a860917ef79c82c3d01645b66b`
reproduced four additional fixture failures: the system manifest omitted the
native builtin, and three billing cases were stopped by the disabled-connector
gate before reaching the backend. The changes above repair their setup and
expectations; native permission and billing implementation are unchanged. The
native qualification workflow now runs both complete test files. Keep the raw
workspace result separate from their subsequent targeted qualification.
