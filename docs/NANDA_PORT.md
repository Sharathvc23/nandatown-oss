# NANDA Town port: Python `nandatown` → Rust `nandatown-oss`

This page tracks how the Python harness at
[`projnanda/nandatown`](https://github.com/projnanda/nandatown) moves into this repository. The
harness has three modes:

- **The Lab:** a seeded simulation over twelve protocol layers.
- **The Track:** a mailbox coordinator with leases and fencing.
- **The Path:** a tester for live A2A endpoints.

All three produce signed evidence bundles.

The end state is one Rust codebase that runs every mode from a `nandatown` CLI and from the
server, with the results shown in the web UI. The Python repository is archived once the
Rust port reaches parity.

## Baseline and freeze

**Parity baseline.** Everything in this port is checked against one fixed Python commit:

| Pin | Value |
| --- | --- |
| Repository | `projnanda/nandatown` |
| Commit | `09317903cd7e33ec2a79b88af447b5403c6d2054` (2026-10-12) |
| Package version | `0.2.0` |

**The Python repository is frozen while the port runs.**

- It takes fixes only, and each fix is mirrored here in the same week.
- Any change in how an evaluator judges a run gets a new evaluator version on both sides. The
  existing version is never edited.
- This keeps the reference data that the Rust tests compare against stable.

## Rust only

The port is written entirely in Rust. No Python code is added to this repository, and no CI job
runs Python. The Python harness is used only to record the outputs the Rust port must
reproduce.

**How the reference data is made:**

- The harness at the baseline commit is run **once, outside this repository**.
- The recorded outputs are committed as plain data under `nanda/<crate>/tests/reference/`.
  These include bundles, event traces, verdicts and HTTP exchanges.
- Each data set carries a `provenance.json`, which names the baseline commit, the command that
  produced it and the date.
- Rust tests compare against these files. Most comparisons are byte for byte.
- Data is re-recorded only when a fix mirrored from the frozen Python repository changes it.
  The re-recording is a separate commit with its own provenance.

**Python-made bundles still verify.** Rust writes the same bytes the Python harness writes for
the same run, so bundles and receipts made with the Python tool keep verifying after the
Python repository is archived. Proving that takes no Python at test time: the Rust output must
equal the recorded Python output.

## Where the code lives

`main` takes upstream Nasiko through a daily sync PR (see [CONTRIBUTING](../CONTRIBUTING.md)),
merged when someone reviews it. The port therefore stays in paths that upstream never touches.

| What | Path |
| --- | --- |
| Rust crates (package prefix `nanda-`) | `nanda/<crate>/` |
| Server module | `server/src/nanda/` |
| UI feature | `ui/shared/features/src/nanda/` |
| Database migrations | `migrations/YYYYMMDDNN_nanda_*.sql` |
| Workflows | `.github/workflows/nanda-*.yml` |
| Scripts | `scripts/nanda/` |
| Docs | `docs/NANDA_*.md` |

### Hooks in synced files

A few files that the sync owns need one small edit each to wire the port in. These edits are
the only ones allowed in synced files, and each stays contiguous so a sync can't half-apply it.

| File | Hook | Phase |
| --- | --- | --- |
| `Cargo.toml` | `"nanda/*",` first in `[workspace] members` | 0 |
| `Cargo.toml` | one `# ─── Nandatown ───` block first in `[workspace.dependencies]`, ending at its first blank line | 0 |
| `server/src/lib.rs` | `pub mod nanda;` and `.merge(nanda::mount(&state))` | Native task evidence |
| `server/Cargo.toml` | first Nandatown production dependency block for the task-evidence/signing crates | Native task evidence |
| `server/src/agent_state/mod.rs` | contiguous path-module hook to NANDA-owned `state_bridge.rs` | Native task evidence |
| `server/src/agent_state/repo.rs` | contiguous path-module hook to NANDA-owned `state_repository.rs` | Native task evidence |
| `server/src/state.rs` | contiguous optional action-gate installation after native MCP state construction | ACT feature proposal |
| `mcp-gateway/Cargo.toml` and `server/Cargo.toml` | Nandatown action-gate dependencies; existing signing crate is production-used | ACT feature proposal |
| `mcp-gateway/src/state.rs` | optional action-gate trait handle, default absent | ACT feature proposal |
| `server/src/mcp/handlers/gateway.rs` | bearer-authenticated immutable HTTP proof context and bound dispatch | Delegation feature proposal |
| `mcp-gateway/src/permissions.rs` | optional per-request holder context | Delegation feature proposal |
| `mcp-gateway/src/protocol.rs` | contiguous protected claim/send/retain branch after existing permission/HITL checks | ACT feature proposal |
| `mcp-gateway/src/provider/generic.rs` | explicit protected single-send client/path, shared response parser | ACT feature proposal |
| `ui/oss/app/src/edition.ts` | the `nandaLayer` entry in `layers` (agent tab and `lab` nav) | 2 |

**Why the `Cargo.toml` hooks come first in their lists:**

- Upstream adds new members and dependency blocks at the end of each list, and inserts new
  entries under its own section comments.
- A hook placed at the head never sits next to either kind of edit, so neither can conflict
  with it.
- The hook check's self-test proves this with a merge simulation.

After every upstream sync, `scripts/nanda/check-hooks.sh` (Phase 0) checks that each hook is
still in place. Nothing else in `cli/`, `server/src/openapi.rs`,
`ui/shared/app-core/src/shell/nav.ts` or the generated OpenAPI schema is edited.

The optional [native task-evidence integration](NANDA_TASK_EVIDENCE.md) proposes
the extra server dependency/auth/storage hooks listed above. It compiles its
NANDA-owned adapters inside the existing private state modules to reuse native
authentication, encryption and version locks without exposing an authenticated
caller constructor or duplicating the store. These additional hooks require
review with that feature; its presence is not a claim that broader Phase 2 or the
native key-store work is complete. The hook self-test also removes each new hook
in turn and requires a failure. Receipt keys remain explicit operator trust
inputs; native identities/canonical bytes remain unchanged.

The optional [ACT action gate](NANDA_ACTION_GATE.md) proposes the additional
hooks above. Protected sends must cross admission after native permission checks
and prevent resends inside transport; a preflight-only module cannot provide
that boundary. These proposed hooks extend the earlier phase-zero restriction
on editing `server/src/state.rs` and the gateway. They require feature review;
the default absent gate preserves the native path. Hook tests remove admission,
retention, retry refusal and installation in turn and require failure.

The optional [bounded delegation](NANDA_DELEGATION.md) extends these proposed
hooks with a trusted per-request HTTP context from the existing bearer handler.
The public unbound dispatcher stays available; it cannot admit delegated effects.
The native state credential bridge exposes scoped broker proposals, while owner
activation stays under native user authentication. No renderer/run token changes
or second runtime are included. Hook removal tests cover the context bindings.

The optional [document disclosure](NANDA_DISCLOSURE.md) reuses the existing
private state auth/storage bridge and owner journal. It adds an explicit document
criterion and separate COSE content type; the sum profile remains unchanged.
Its production dependency is included in the guarded Nandatown block. Private
preparation is not a portable export, and current consent/import commit share
one native PostgreSQL transaction.

## The twelve layers on this platform

The Lab's twelve layers are replaceable protocol components. The table below shows which
existing `nandatown-oss` service does each layer's job for real, deployed agents. It answers
step 1 of [issue #11](https://github.com/projnanda/nandatown-oss/issues/11).

How to read the coverage column:

- **Covered:** a production service does the job.
- **Partial:** a service covers part of it.
- **Gap:** nothing on the platform does it yet. The Lab version is the only one.

| Layer | What it does in the Lab | Service here | Coverage |
| --- | --- | --- | --- |
| transport | Delivers envelopes; injects drop, duplicate, delay and rate faults | Single ingress through `server/src/agent_proxy.rs` and `server/src/router/a2a_dispatch.rs`. Agents are never publicly reachable. | Covered (no fault injection) |
| communication | Envelopes, conversation ids, correlation | A2A types in `types/src/a2a.rs` (A2A 1.0 via `a2a-lf`) and the client in `react-agent/src/a2a.rs`. Correlation uses W3C `traceparent`. | Covered |
| identity | Per-agent keys, AgentFacts-style cards | Agent tokens from `auth/src/service.rs` (`issue_agent_token`), session-bound tokens in `session-token/`, Ed25519 assertions in `auth/src/assertion.rs`, and an `AgentCard.json` per agent | Partial: cards are not signed (`docs/A2A_PROTOCOL.md`, `signatures: None`) |
| registry | Publishes cards, looks up capabilities | A2A registry `server/src/registry_a2a.rs` (`POST /a2a/v1`), `orchestrator/src/agent_registry.rs` and `react-agent/src/registry.rs` | Partial: capability filtering and a registry card are still open (`docs/A2A_REGISTRY_DESIGN.md`) |
| auth | Signs and verifies messages and cards | Agent-to-agent grants `server/src/agents/grants.rs`, caller resolution `server/src/auth/agent_caller.rs`, `server/src/acl.rs` and delegation `server/src/auth/delegate.rs` | Covered (authorization), Partial (message signing) |
| trust | Reputation from receipts | — | Gap |
| payments | Balances, transfers, escrow; money is conserved | Metering and spend limits: `pricing/` (`PriceBook`, `UsageLedger` in `pricing/src/ledger.rs`), `server/src/usage/`, `server/src/spend_gate.rs` and `savings/` | Partial: no value transfer between agents |
| coordination | Announce, bid, award | Multi-agent flows in `orchestrator/src/maf/`, agent routing in `orchestrator/`, `flow/`, the claim and lease dispatcher in `hitl/src/dispatcher.rs`, and single-flight `leader/` | Partial: no contract-net bidding |
| negotiation | Alternating offers to an agreed price | — | Gap |
| memory | Durable memory per agent | `server/src/agent_state/` (`/api/agent-state`) and the SDK `agents/common/nasiko_state.py` | Covered (`docs/AGENT_STORAGE.md` level 1) |
| privacy | Declared fields never leave the run | Value-based redaction `utils/src/redact.rs`. `llm-router/`, `mcp-gateway/` and `secrets/` keep credentials out of agents. | Partial: no field-level redaction declared per run |
| data_facts | Signed records from one observer, about one subject, at one time | Traces and events through `observability/` (OTel → Tempo and Loki) and `event-store/` | Partial: records are not signed |

**What the map means for the port:**

- **The Lab keeps its own layers.** It needs them to be deterministic and swappable, so it does
  not call these services.
- **The Path and the Track test the services in this table.** In server mode they reach
  deployed agents through the proxy, so a passing run says something about the real
  platform.
- **The gaps are candidate platform features, not port work.** These are trust, negotiation and
  value transfer between agents, plus signed cards and data facts.

## Python → Rust inventory

Every Python module listed below has one destination.

- **Line counts** are for the baseline commit.
- **Phase numbers** follow the plan in the next section.
- **Tests:** each crate ports the intent of the Python tests that cover its modules. There
  are 786 test functions in 63 files in total.

### Evidence and identity (Phase 1)

| Python | Lines | Rust |
| --- | --- | --- |
| `records.py`, `schemas.py` | 220 | `nanda-records`: Python-exact JSON (`pyjson`), `fingerprint`, record types |
| `evaluator.py` (shared verdict helpers) | — | `nanda-records`: `stage_verdict`, `cascade_unreached`, `trait Evaluator` |
| `identity_portable.py` | 539 | `nanda-identity`: `did:town` ids, Ed25519 signing, grants, key store |
| `bundle.py`, `receipt.py`, `report.py`, `replay.py` | 1338 | `nanda-evidence`: bundle writer and verifier, attestations, receipts, reports |
| `visualizer.py`, `mirror.py`, `board.py`, `campaign.py` | 666 | `nanda-evidence` |
| `url_credentials.py` | 413 | `nanda-evidence`: `Scrubber` |

### Path (Phase 2, milestone 1)

| Python | Lines | Rust |
| --- | --- | --- |
| `path_runner.py`, `path_profiles.py` | 1178 | `nanda-path`: six stages and six frozen profiles |
| `a2a_adapter.py`, `a2a_transport.py` | 416 | `nanda-path`: `BoundedHttp` and the reference seller |

### Lab (Phase 3)

| Python | Lines | Rust |
| --- | --- | --- |
| `sim/engine.py`, `sim/scenario.py`, `sim/runner.py`, `sim/api.py` | 524 | `nanda-lab`: `PyRandom`, `Engine`, `TownApi` |
| `layers/*` | 974 | `nanda-lab`: one trait per layer plus the 15 built-in plugins |
| `sim/agents.py` | 512 | `nanda-lab`: the 14 roles |
| `sim/validators.py` | 1510 | `nanda-lab`: `LabEvaluator` (`lab-0.2.6`) |
| `sim/upstream.py`, `compare.py` | 342 | `nanda-lab` |

### Track (Phases 4 and 5)

| Python | Lines | Rust |
| --- | --- | --- |
| `coordinator.py`, `client.py` | 622 | `nanda-track`: coordinator and protocol router |
| `db.py` | 675 | `nanda-track-sqlite` for local runs; `PgTrackStore` in `server/src/nanda/` for the server |
| `runner.py`, `profiles.py` | 932 | `nanda-track`: launchers and the 10 profiles |
| `evaluator.py` | 735 | `nanda-track`: `TrackEvaluator` (0.2.0–0.5.0) |
| `participants/*` | 894 | `nanda-track`: buyer, seller, LLM and A2A participants |

### Integrations and front ends (Phase 6)

| Python | Lines | Rust |
| --- | --- | --- |
| `onramp.py`, `protocols.py`, `pulse.py`, `new.py`, `skills/` | ~1120 | `nanda-integrations` |
| `mcp_adapter.py` | 343 | `nanda-integrations`, reusing the protocol types in `mcp-gateway/` |
| `cli.py` | 1167 | `nanda-cli`: the `nandatown` binary |

### Not ported

| Python | Lines | Instead |
| --- | --- | --- |
| `tui.py` | 556 | The web UI (Evaluations tab and Lab page) |
| `square/` | — | Dropped. Only stale `.pyc` files are left on `main`. |
| `apps/nest-dashboard` | — | Moves to its own repository in Phase 7. It never called the harness. |

## Compatibility rules

These rules keep the Rust port compatible with the bundles the Python harness produced:

- The Rust verifier accepts every bundle the Python harness produced.
- Rust writes the bytes Python would have written.

- **Hash bytes as stored.** A verifier hashes record files exactly as they are on disk. It
  re-serializes only to build canonical JSON. Canonical JSON means sorted keys, `,` and `:`
  separators, and non-ASCII characters left unescaped.
- **Write Python's exact bytes.** Each record file keeps the format Python gives it:

  | File | Format |
  | --- | --- |
  | `profile.json`, `run.json`, `result.json` | pydantic, `indent=2` |
  | `events.jsonl` | pydantic, compact |
  | `intents.jsonl` | `json.dumps` defaults: `", "` and `": "` separators, ASCII-escaped |
  | `manifest.json`, `attestation.json` | `json.dumps(indent=2)` |

  Floats follow Python's `repr`.
- **The same seed gives the same trace.**
  - The Lab's random source is a port of CPython's Mersenne Twister.
  - CPython calls it only from `layers/transport.py` and `layers/identity.py`.
  - Reference traces, recorded once at the baseline, cover every bundled scenario over a
    fixed set of seeds.
  - Rust output must match these traces byte for byte.
- **Old bundles keep replaying.**

  | Mode | Evaluators that replay |
  | --- | --- |
  | Track | 0.2.0 to 0.5.0 |
  | Lab | `lab-0.2.6` |
  | Path | `path-0.2`, `path-0.3`, `quote-intent-0.1` and `0.2`, `order-conflict-0.1` |

  Bundles from `lab-0.2.0` to `0.2.5` and from `path-0.1` are reported as "accepted, no
  replay".

## Security changes from the Python harness

The port fixes the following instead of carrying them over:

| Python behaviour | In the port |
| --- | --- |
| Join and admin tokens compared with `!=` (`coordinator.py:231`, `db.py:256`) | Tokens stored as hashes and compared in constant time |
| Private keys stored as plaintext hex files | OS keychain for the CLI; encrypted user secrets on the server; a file store only on explicit request, with a warning |
| `--plugin` and scenario `plugin_files` run arbitrary Python | Plugins are Rust, registered in one place. Scenario files carry no code. |
| `cmd:` participants inherit the operator's whole environment | Cleared environment plus an allow-list. The server never runs `cmd:` participants. |
| External URLs fetched as given | Private-address checks on the server, plus size limits on uploaded bundles |

## Plan and progress

Each phase ships as a series of small pull requests from `nanda/<phase>-<slice>` branches.

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | This document, empty crates, hook check, CI, recorded reference data (no Python code) | In progress |
| 1 | `nanda-records`, `nanda-identity`, `nanda-evidence`, and the CLI `evidence` and `identity` commands | Not started |
| 2 | **Milestone 1:** `nanda-path`, `nandatown test`, the server API and storage, and the Evaluations tab | Not started |
| 3 | `nanda-lab`, `nandatown sim`, the Lab page | Not started |
| 4 | `nanda-track`, `nanda-track-sqlite`, `nandatown track` | Not started |
| 5 | The Track on the server: Postgres store, replicas, participants that are deployed agents | Not started |
| 6 | Integrations: onramp, protocols, pulse, board, `new`, skills, `mcp` | Not started |
| 7 | Cutover: final Python release, move the dashboard, archive the Python repository | Not started |

### Command mapping

| Python `nandatown` | Rust `nandatown` |
| --- | --- |
| `test-agent` | `test` |
| `run` (Track profile) / `run` (Lab scenario) | `track run` / `sim run` |
| `scenarios`, `layers`, `compare`, `campaign` | `sim …` |
| `profiles`, `coordinator` | `track …` |
| `report`, `verify`, `replay`, `visualize`, `receipt`, `verify-receipt`, `proof`, `mirror`, `recover`, `board`, `schemas` | `evidence …` |
| `identity new`, `list`, `grant` | `identity …`, plus `import-legacy` |
| `import-pr`, `protocols` | `protocols import-pr`, `protocols list` |
| `onramp`, `services`, `pulse`, `new`, `skills`, `mcp`, `a2a` | Same names |
| `ui` | Opens the web UI's Lab page |

The old top-level names stay as hidden aliases for one release after the cutover.

## Earned Scope follow-up

The optional [earned autonomy profile](NANDA_EARNED_SCOPE.md) reuses the native
action guard, encrypted owner extension, ARP observations and existing dispatcher.
It adds an owner-authenticated management module and guard registration inside
NANDA-owned paths, and a dependency in the existing guarded NANDA block. The
existing ACT AAE decision includes the coarse scope/level/mode reference. Hook
checks protect guard installation, routes, refusal recording and that reference;
no second runtime, Python sidecar or monetary policy is introduced.
