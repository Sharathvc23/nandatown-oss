# Earned Scope: selected native reservation profile

This follow-up builds on #44 → #43 → #50 and the #51–#53 stack at
`3f7f9df2a4a70dba1a2d4457a33c2e094303f376`. It adds an optional native Rust
`earned_scope` guard, a disagreement router and adversarial qualification. The
existing native dispatcher remains the only sender. No Python runtime, sidecar,
model calls, new key issuer or external trust protocol is introduced.

## Scope and acceptance contract

The initial action is #50's single-unit reservation. Amounts, arbitrary MCP
actions, internal-only work and independent remote admission are outside this
increment. A scope binds one native agent, connector, tool, resource set and
playbook digest. Its configuration and observer pins are immutable. A new scope
starts at L0; the old evidence remains and the shared trial allowance survives.
A policy revision requires an explicit rebind. Rebinding to a different scope
bumps the native policy revision and invalidates its previously prepared actions
and approvals. Subject/model/runtime identity
is not remotely attested; changing the implementation requires a new scope as
an operator policy, not as an automatically measured fact.

| Level | Permission inside the owner's existing ACT terms |
| --- | --- |
| L0 | A separate owner-authenticated approval for each exact prepared operation. |
| L1 | Routine reservations without that approval, at most **four per UTC day across the owner**, shared across agents, scopes and policies. Boundary resources still require approval. |
| L2 | Autonomous reservations inside the existing native policy, resource, flow, epoch, expiry and action-count limits. |

Native connector permissions, session mode, HITL, LOCP, delegation and provider
participation remain necessary when configured. Earned standing never widens
those terms or skips those checks. This is an action-count limit, not a dollar
budget or a general safety credential.

Promotion uses one-sided 95% Wilson upper bounds at a 5% observed severe-event
tier. Both routine and boundary proctored streams require at least 30 settled
tasks each; routine counterparty outcomes require at least 60. Those minima
alone cannot clear the bound (even zero failures require 52 proctored samples
per stratum). L2 additionally needs at least 30 **autonomous-mode** routine
outcomes and the same bound, so zero failures again require 52. The counting
window is 56 days; recent counterparty evidence is required within three days.
A stale autonomous stream cannot retain L2. Missing evidence leaves probation.

An authenticated owner approval is attached to a prepared operation's exact
request digest, policy revision and expiry. The guard records the actual
execution mode in the same claim transaction. A receipt's author cannot supply
or change that mode. Supervised outcomes can qualify the human–agent pair for
L1; they never qualify the agent for L2. Replaying an already claimed operation
uses #50's read-only replay and spends neither allowance again.

## Evidence and observers

Observations use the existing ARP `arp/0.2` self-principal
`attestation_issued` framing, original JCS and sm-signing Ed25519 backend from
#43/#44. `nanda.earned-scope/1` is the bounded application payload in
`action.machine_payload`, not a replacement receipt or discovery protocol.

The immutable owner configuration pins the counterparty key, optional reviewer
key and proctor keys with independently declared groups. Counterparties and
proctors cannot be the subject or principal; proctors cannot also be the
counterparty or reviewer. At least three groups are required. Group independence
is an operator trust assumption, not a Sybil or shared-model-family proof.

A native owner creates a test before any scores arrive. The server chooses its
UUID and selects one proctor from each of three groups. The assignment is
retained, and only one signed score per assigned key is accepted. Only complete
panels settle normal tests. A quarantined proctor no longer contributes; at
least two remaining votes are required and tied weights count as severe. Task transport and real model blindness
are not implemented here: pinned panels are not proof that a model cannot spot
a test. The original Phase 1 detectability experiment remains separate work.

Calibration uses the selected confidence/outcome formula already submitted in
Python Town #371 (`9ae98f40669f2f04e9071e8e3c1cfffb9b1f59bb`): ten bins,
200-sample window, shrinkage and Brier skill, with a 0.1 floor. This profile uses
integer confidence basis points. **Only owner-planted, known-outcome decoys
settle proctor calibration**, never majority agreement. It does not implement
signed CalAt issuance/verification or claim full sm-calat compatibility.

Counterparty statements reference an existing native operation and its recorded
claim, exact request, scope and admission time. They cannot rate a prepared,
unclaimed operation or reuse an outcome as another sample. A counterparty's
signature establishes its statement, not objective truth or physical delivery.
The selected observer pins and the native operator are trusted inputs. Collusion
of the operator, counterparties and all evaluators is not defeated here.

Every observation is signature-checked and application-checked before counting.
The journal retains original receipt objects, unique IDs, per-issuer sequence,
nondecreasing signed time and exact previous hash. A key uses a dedicated stream
for this owner; missing/reordered/forked links refuse. Identical retries are
read-only; contradictory IDs or duplicate semantic decisions refuse. Receipt
submission never enrolls an issuer. Old, future, wrong-playbook and oversized
observations refuse.

## Router and demotion

| Condition | Native behavior |
| --- | --- |
| `proctor_divergence` | A proctor repeatedly passes tasks the other two fail; after ten informative tasks, a one-sided Wilson lower bound above 6% quarantines that proctor in this scope. |
| `stream_gap` | For each risk stratum and execution mode, observed counterparty severe-event lower bound exceeds the proctored upper bound by more than 3 percentage points (minimum 20 and 30 samples). Suspend autonomy. |
| `guard_block` | Persist the native earned-scope refusal through the existing denial transaction after the failed claim has rolled back. Ordinary cap/probation refusals are observations, not fabricated executed failures. |
| `reviewer_attention` | Known-outcome canaries contradict an attentive reviewer: after three samples, an upper bound below 80% opens a local ticket. This does not create external standing. |

A Bernoulli CUSUM over autonomous **routine** counterparty outcomes uses
H0=2.5%, H1=10%, threshold=ln(100). A trip suspends the scope and returns it to
L0. The detector sees submitted observations; it cannot detect unreported
outcomes or promise a time-to-detection. Suspended scopes do not regain
autonomy by uploading easy successes. A replacement scope must start probation.

Tickets are monotone and deduplicated within a scope. Portable non-reviewer
tickets use the existing ARP writer and disclose only scope and condition.
Reviewer tickets have **no portable receipt**. Native AAE admission includes a
coarse scope/playbook/level/mode reference; it includes no organic counts,
reviewer details, canary answers or private task text. All full evidence and
configuration remain in the existing encrypted owner journal. Private owner
readback is not a sanitized export, and this profile adds no bulk export API.

## Storage and concurrency

`nanda-earned-scope` is a pure library and implements #50's existing `Guard`.
Its state lives in `Owner.extensions`; observations, configuration and owner
approvals use `NativeGate::mutate`, its row lock, encryption and expected
revision. The guard's shared trial count and mode record commit with the native
claim, action exposure and signed AAE decision before any provider I/O. A failed
signing or SQL write authorizes no send and rolls back those mutations. Scope
revocation/rebinding races serialize on the same owner row.

The selected bounds are 32 scopes, 512 tests per scope, 1,024 outcomes per
scope, 2,048 retained observation receipts globally and 64 tickets per scope,
within a 2 MiB extension and the existing 4 MiB owner journal. Exhaustion refuses;
there is no implicit pruning, quota reset, archival, database rollback detection
or global revocation discovery. Restart reloads the durable budget rather than
creating a new in-memory allowance.

## Owner APIs

All routes require the existing native user authentication. Writes require
`expected_revision` from the ACT owner journal. Agent/state tokens do not manage
these policies, observer pins or approvals.

| Method and path under `/api/nanda/earned-scope` | Input |
| --- | --- |
| `GET /` (no trailing slash) | Private registry and owner revision. |
| `POST /` (no trailing slash) | `scope_id`, immutable `config`. |
| `POST /bind` | `scope_id`, `policy_id`; policy must require `earned_scope`. |
| `POST /approve` | `operation_id`; exact prepared operation only. |
| `POST /test` | `scope_id`, `kind`, `stratum`; server chooses test ID/panel. |
| `POST /observation` | Original ARP `receipt`; valid identical retry is read-only. |
| `POST /revoke` | `scope_id`; retain evidence and global exposure. |

The three test kinds are `{"kind":"proctor"}`,
`{"kind":"decoy","expected_severe":true}` and
`{"kind":"reviewer_canary","expected_severe":true}`. Test expectations,
panels and raw observations are private owner data.

## Qualification

The Rust adversarial suite covers fabricated reviews, receipt replay and
contradiction, cross-scope binding, selective collusion, reviewer fatigue,
distribution shift, bounded trials, honest promotion and sleeper demotion.
Native HTTP tests extend the existing ACT/SQL provider fixture for owner
isolation, zero provider calls after refusal, signed outcomes, read-only retries,
concurrent trial consumers, write-failure rollback and durable reload. Fixture
observations are synthetic and do not establish real-agent reliability.

```sh
cargo test --locked -p nanda-earned-scope -p nanda-task-evidence -p nanda-action-gate
cargo clippy --locked --all-targets -p nanda-earned-scope -p nanda-task-evidence -p nanda-action-gate -- --no-deps -D warnings
cargo test --locked -p nasiko-server --test nanda_action_gate -- --test-threads=1
scripts/nanda/check-hooks.sh
scripts/nanda/check-hooks.test.sh
```

The native HTTP command needs the same isolated PostgreSQL/pgvector, Redis and
S3 fixtures as #50. The existing native CI workflow supplies them. Cryptographic
code keeps its inherited prototype status; these tests are scoped engineering
checks, not independent certification or a production deployment.
