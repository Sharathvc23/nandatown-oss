# Native ACT action gate, selected profile

This opt-in contribution adds an argument-level gate at the existing native
MCP dispatcher. It reuses native user/agent authentication, flow participants,
connector permission and human approval. It starts no second runtime, replaces
no native issuer, and makes no assertion about enterprise feature availability.
It is stacked on the task-evidence/signing contributions (#43/#44).

The initial profile is `nanda.action-gate/1`: a single-unit reservation through
one operator-pinned generic MCP connector/tool. An arbitrary MCP provider does
not gain ACT participation merely by being reachable. The provider must accept
the wrapped request and implement durable occurrence admission and the signed
sealed fence contract below. Other actions/transports require another explicit
profile; this is an action-count limit, not a monetary cap.

## Authority and transaction

The authenticated native owner explicitly initializes an encrypted journal,
creates terms for an owned agent in a live native flow, adopts a provider fence,
and prepares a stable operation UUID. MCP arguments contain the exact prepared
`resource` and `quantity:1`, plus `_nanda_action:{"operation_id":"UUID"}`.
The reserved metadata is removed before comparison. An RPC ID or raw trace
header never creates or substitutes for the owner-assigned occurrence.

Under one PostgreSQL owner-row lock, native admission rechecks the verified
flow, agent/connector/endpoint/tool, current policy, expiry, epoch and recovery
generation; checks the exact request digest and shared owner/policy allowance;
and runs every required registered guard. The claim, allowance exposure and
signed AAE decision commit together in the encrypted native store. Missing
guards, signing failure or failed persistence yield no send permission. Pure
library transitions mutate a private copy; callers must discard it on error.
`NativeGate::mutate` supplies that rollback boundary.

Only after commit does the existing native dispatcher send once. Protected
transport disables reqwest retries and redirects, MCP initialization/resend,
and endpoint-refresh/resend. It can reuse an already negotiated MCP session;
operators should arrange session initialization before preparing an effect.
A missing/stale session consumes the claim and remains unknown. The protected
clients use native DNS/private-address guards and normal TLS roots; no implicit
fallback to an injected/custom client is allowed.

Replaying a claimed operation returns its stored state and response with
`may_send:false`, using the current RPC ID. It neither writes the journal nor
sends again. A JSON-RPC success is only a retained provider assertion: the
operation remains `unknown` until a verified sealed fence reconciles it.
Exposure is never refunded automatically, even after a proved no-effect result.
The journal has fixed capacities (128 policies, 1024 operations, 4096 decisions,
4 MiB plaintext); expiry does not erase deduplication or reset usage. Capacity
exhaustion refuses; unbounded unattended operation/archival is outside this PR.

## Provider and recovery contract

Occurrence identity is ACT's SHA-256 of RFC8785 owner/tenant/job/operation JSON.
A provider receives that occurrence, exact request/digest, assignment epoch,
recovery generation and pinned provider/environment identity. The provider must
validate its own profile and authoritatively serialize admission with fencing
across every declared covered path, account and pending intent. An HTTP result
or an in-memory counter cannot establish this barrier.

Provider receipts preserve original ACT detached ES256 JWS: retained protected
header bytes, RFC8785 detached payload, pinned P-256 JWK/thumbprint. Admission
requires the original selected `fence_adoption_receipt`, exact scope/profile,
monotonic sequence/digest, `sealing:sealed`, complete negative results, and
entries matching known claimed operations. Partial/fixture-only receipts,
untracked operations, conflicting results and unsupported statuses refuse.
Late-adoption `prior_activity` is a separate unsupported contract.

Replacing the executor or binding a new native flow increments its epoch and
deactivates the policy. Native flow status follows the existing lifecycle and
delayed stale-flow sweeper; a restart alone need not close a running flow. The
gate rechecks that current status and cannot reactivate a completed flow. The
owner can bind a new live flow only in a new inactive epoch, and needs the
provider fence below before proceeding. A
verified fence must adopt the new epoch and seal every retired epoch before
activation. It reconciles old `unknown` operations to `applied` or
`failed_no_effect`, and retires unsent prepared operations. Owner recovery holds
increment the recovery generation and all assignment epochs, and remain held
until every policy has a verified fence. The held usage remains intact.
Credential revocation is still needed to distinguish old processes that share
the same native agent identity; epoch checks alone do not identify a machine.

## Native integration and configuration

Set `NANDA_ACTION_PROFILES` to a strict public JSON object:
`{"format":"nanda.action-bindings/1","tenant_id":"UUID","bindings":[{"connector_id":"UUID","tool":"reserve","profile":PROFILE}]}`.
The typed `Profile` includes endpoint, profile ID/version/digest,
provider/environment/resource scope, covered path and a public P-256 JWK with
its RFC7638 `kid`. See the intentionally public reference profile under
`nanda/action-gate/tests/reference`; it is test data, not a deployable provider.
Endpoint pins reject URL userinfo, queries and fragments. Configuration is
server-held, never enrolled from offered evidence.

`NANDA_ACTION_SIGNING_KEY` is the base64-encoded existing sm-signing Ed25519 seed
or supported private encoding, loaded only in memory. Use secret injection;
never commit it or include it in API responses. The encrypted journal retains
only the public key. A changed key makes old journals unavailable rather than
silently reissuing authority. Native key rotation/#39 integration remains open.
An absent profile setting leaves the feature uninstalled. A present malformed
setting or unavailable signer installs a rejecting gate instead of bypassing it.
No configuration in this PR enables deployed services automatically.

Existing native owner authentication protects these routes:

| Route | Request/purpose |
| --- | --- |
| GET `/api/nanda/actions/owner` | Read caller's encrypted journal and evidence |
| POST `/api/nanda/actions/owner` | Explicit `max_actions`, `expires_at` initialization |
| POST `/api/nanda/actions/policy` | `expected_revision`, typed `terms` |
| POST `/api/nanda/actions/prepare` | Revision, operation/policy IDs, request and expiry |
| POST `/api/nanda/actions/fence` | Revision, policy ID, original receipt and detached signature |
| POST `/api/nanda/actions/recovery` | Revision, `finish:false` to hold; `true` to finish |

All mutations except explicit initialization require the current owner revision.
An owner UUID supplied in a request does not select a journal. API reads are
owner-private and contain retained provider responses; they are not an
unauthenticated disclosure format. The SQL migration creates only an encrypted
owner-state row, not another user or token store. Deleting an owner requires
explicit handling of this retained journal (`ON DELETE RESTRICT`).

## AAE and offline evidence

AAE's original eight-field classical envelope uses sorted compact Python
`ensure_ascii=True` JSON, **not RFC8785**. The Rust implementation keeps those
rules separate and limits numbers to exact bounded integers. The actor is the
owner component identity; signed params bind the actual native agent, flow,
connector, occurrence, policy revision, epochs and request digest. Hybrid/PQ
extensions and a general-purpose ACT service are outside this profile.

`nanda-action-verify OWNER_UUID PUBLIC_HEX HEAD_HEX_OR_empty COUNT` reads the
JSON envelope array on stdin. The public key, head and count must be retained
independently of that array. It verifies signatures, actor, predecessor hashes,
order and completeness relative to those anchors; it reports current authority
as `unknown`. It does not establish current revocation, permission or provider
status offline. An unanchored chain can be truncated by its exporter.

## Provenance and qualification

Rust tests compare four artifacts issued by original sm-aae and thirteen ACT
provider signature/fence cases recorded outside OSS. Source revisions, file
hashes, recorder/reference hashes, declared reference dependency and retained
MIT notices are in `tests/reference/PROVENANCE.json`. No Python code or Python
CI is introduced. Native implementation dependencies already exist in the
workspace lockfile; no third-party version/toolchain change is required.

The native HTTP suite uses real PostgreSQL/Redis/S3 and native credentials,
permissions, flow and encrypted storage against an independently implemented
SQL provider. Separate provider calls and durable effects test concurrent
claims, shared-budget races, journal-write rollback, replay/reload, revocation,
flow closure, dropped responses, session and redirect refusal. A durable pending
provider intent is fenced while blocked before admission: it cannot later apply.
The provider fixture is a test contract, not an audit of external deployments.

Validation commands (fixture endpoints follow `server/tests/common/mod.rs`):

```sh
cargo test --locked -p nanda-action-gate
cargo clippy --locked -p nanda-action-gate --all-targets -- --no-deps -D warnings
cargo test --locked -p nasiko-server --test nanda_action_gate --test nanda_task_evidence --test agent_state --test mcp_gateway_auth --test mcp_permissions_v2 -- --test-threads=1
scripts/nanda/check-hooks.sh
scripts/nanda/check-hooks.test.sh
```

The NANDA task-evidence workflow runs the action library and native HTTP suite;
NANDA CI retains its existing 80% aggregate line floor. Proposed additional
sync-owned hooks are listed in `NANDA_PORT.md`; maintainer review is required
before merging this optional feature. It does not close general recovery #27,
spend cap #28, identity/key-store #39, arbitrary-provider or cross-control-plane
continuity. LOCP and child delegation are later stacked increments.
