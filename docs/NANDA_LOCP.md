# Native LOCP policy enforcement, selected profile

This opt-in increment composes LOCP with the ACT action gate in #50. Native
connector permission, human approval and live-flow checks still apply. The
initial integration uses owner-managed policy/challenge/submission APIs and the
same protected single-unit MCP reservation. It adds no runtime, browser token,
external key resolver or independent action dispatcher.

## What is verified

`nanda-locp` preserves the supported original `locp-verdict/1` document, policy
signature domain (`locp-policy/1`), fact signature domain (`locp-fact/1`), salted
leaves, input commitment, outcome and ordered condition-trace digest. These use
RFC8785 bytes through the existing pinned sm-signing implementation. A verdict
is unsigned: changing its audience and nonce can preserve its inner signatures.
The native challenge supplies the held audience/nonce/subject, and a successful
ACT claim signs the exact document reference in the original AAE reserved
`stellarminds.ai.evidence` field. Neither document labels nor a caller's
`COMPLIANT` string grant authority by themselves.

The initial MRR grammar is explicit: fixed scalar string/boolean/null/bounded
integer values; `==`, `!=`, numeric `< <= > >=`, scalar `in/not_in`, and string
`contains`; required and discretionary conditions. Missing required facts fail,
missing discretionary facts require review, and source outcome/trace semantics
are retained. Dates must be exact whole UTC days, status must be `ACTIVE`, and
the effective/end window must contain the verification day. Unknown members,
computed expressions/formulas, regex, applicability blocks, floating values,
array/object facts, weighted scores, defeasible theories and delegated/DID trust
are refused. This is selected-profile interoperability, not a replacement for
every LOCP evaluator feature or a legal-compliance certification.

## Native authority and lifecycle

An authenticated native owner installs an authority-signed policy with explicit
public authority/attester pins and required/optional fact scopes. Authority
names are scoped to that configured policy, and fact signers are scoped to paths
and the challenge's native agent subject. `action.digest`, `action.resource`
and `action.quantity` always require independently pinned observers. If
`review.approved` is configured, its public reviewer key must differ from the
action observer keys. Offered evidence never enrolls a signer or changes scopes.

An action policy must name the `locp` required check. A prepared operation then
receives a server-generated one-use nonce, native agent subject and audience
hash of its owner, tenant, operation, agent, exact request, action/LOCP policy
revisions, assignment epoch and recovery generation. This is a challenge for one
already prepared operation, not an agent-selected request ID.

Submission verifies all signatures, each disclosure exactly once, sorted
commitments, signer/path/subject scopes, freshness and replayed outcome/trace.
Facts cannot be observed in the future and may be at most the configured 1–300
seconds old. Native action facts must equal the actual prepared request,
including a signed quantity or resource that falsely describes that request.
Noncompliant/review/partial/not-applicable verdicts can be retained as verified
assessments but cannot authorize the protected action.

At the real claim, the guard repeats verification against current policy/pins,
checks the live challenge and actual operation, accepts only `COMPLIANT`, and
consumes the nonce. Consumption, shared action exposure and the signed AAE
reference use the **same owner-row transaction**. Failed signing or journal
persistence rolls back the nonce as well as the allowance. Concurrent requests
for the same operation can cause only one fresh provider send. A committed
replay does not consume again or make another provider call.

Changing/revoking policy or pins invalidates outstanding submissions. A still
prepared operation can receive a new challenge after such a change, expiry, stale facts or a noncompliant/review assessment;
the old snapshot remains in history. Historical verification does not establish
current authority. Configuration, signed policy, original document and private
fact disclosures are retained in the encrypted owner journal. These owner-only
readbacks must not be copied into a public disclosure package.

## API and startup

LOCP routes are installed with the configured native action gate. They inherit
its existing native user authentication and owner selection; submission is an
owner-managed workflow in this first increment, not a new agent credential.
No startup setting automatically forces LOCP onto unprotected native tools.
`from_env` registers the builtin guard; a missing guard named by an action policy
still refuses. The separate read-only SSR delegation endpoint is unchanged.

| Route | Request/purpose |
| --- | --- |
| GET `/api/nanda/locp` | Caller-private registry, snapshots and owner revision |
| POST `/api/nanda/locp` | `expected_revision`, typed `config` |
| POST `/api/nanda/locp/revoke` | `expected_revision` |
| POST `/api/nanda/locp/challenge` | Revision and prepared `operation_id` |
| POST `/api/nanda/locp/submission` | Revision, `challenge_id`, document, disclosures |
| GET `/api/nanda/locp/challenge/{id}` | Caller-private original snapshot/readback |

`Config` includes the policy and signed policy, trust maps, expiry and maximum
fact age. Trust maps contain `authorities`, `attesters`, `required_attesters`
and `optional_attesters`. The native HTTP test and recorded reference data are
complete examples using intentionally public fixture keys. Use independently
managed keys and observed facts for a real participating provider.

All mutations require the current whole-owner revision. Limits include 64
conditions/facts, 32 pins per role, 128 retained challenges, a 2 MiB extension
and the ACT journal's shared 4 MiB limit. The native API's existing 64 KiB body
cap may be stricter than the library's artifact caps. Expiry does not erase
history or reset budgets. Capacity exhaustion refuses; archival is not included.

## Provenance and tests

Original LOCP `23b58b189d33e957d57d89bbb2e82c9870c50d7b` generated six verdicts
outside this repository: compliant, needs-review, partial, noncompliant,
not-applicable and a signed boolean used as quantity. Rust checks exact outcome,
ordered trace, signatures, leaves/commitment and document/evidence hashes.
Original AAE envelopes also commit each verdict reference, with byte-for-byte
Rust comparisons. Source/file/reference/recorder hashes and MIT notice are in `tests/reference`.
No Python source or Python CI is shipped upstream and no third-party version or
toolchain upgrade is part of this contribution.

Pure tests cover altered labels/policy/signatures/leaf values, wrong reviewer,
stale/future observations, unsupported grammar, current policy replacement,
revocation, native false facts, one-use consumption, history and the signed AAE
commitment. The native HTTP scenario uses real Postgres/Redis/S3, authenticated
native routes and the SQL provider from the ACT suite. It injects a journal-write
failure after verification and checks that nonce/allowance/evidence roll back,
then races two native callers and checks one provider entry/effect.

```sh
cargo test --locked -p nanda-locp -p nanda-action-gate
cargo clippy --locked -p nanda-locp -p nanda-action-gate --all-targets -- --no-deps -D warnings
cargo test --locked -p nasiko-server --test nanda_action_gate -- --test-threads=1
```

This feature narrows action-bound policy/evidence gaps. General trust delegation,
external deployment attestations, full regulatory/formula coverage, public fact
publication and cross-control-plane handoff remain outside this profile.
