# Consent-bound native document disclosure

This optional feature adds independently checked explicit-span redaction and a
separate release/import workflow to one existing control plane. It uses native
agent-state credentials, native user auth, the encrypted ACT owner journal and
native encrypted agent KV. No second runtime, hosted Town topology, Python
sidecar or agent/model call is needed.

## Document criterion and private preparation

`nanda.document-redaction/1` is a new criterion in `nanda-task-evidence::document`.
The existing `nanda.task-evidence/1` sum criterion, APIs and receipt bytes are
unchanged. An input has canonical padded base64 UTF-8 bytes and at most 64
ordered, disjoint, nonempty `[start,end]` spans over Unicode code points. The
source cap is 16 KiB. Invalid UTF-8, noncanonical base64, negative/noninteger
indices, overlaps and out-of-range spans refuse. Adjacent spans are allowed;
combining marks count separately and text is never normalized.

The producer builds output from Unicode scalar values. The independent checker
compares unchanged UTF-8 byte segments, exact `[REDACTED]` markers, the remaining
suffix and independently computed source/output hashes. It does not call the
producer or trust a signed result. Preparation accepts only an exact checked
result and stores its input, output and signed document assessment privately in
the encrypted owner journal. Repeating the same task/input/output is idempotent;
a changed result under the same task refuses. No source bytes or preparation
history are included in portable disclosure evidence.

A separate signed disclosure manifest names a **different** task and the digest
of the approved public artifact. Native acceptance rechecks the private prepared
result and that exact artifact, then signs a disclosure acceptance. These are
NANDA-owned document tasks/status records, not an implementation of every native
MAF/A2A task lifecycle or a widening of the sum-only ARP receipt profile.

## Authority and consent

Owner configuration pins a subject Ed25519 key and immutable control-plane UUID.
In the initial profile the subject is the native owner. Subject key revisions
increase on every update; revocation/lease changes invalidate old authority.
Source keys reuse the owner's explicit native holder pins from
[delegation](NANDA_DELEGATION.md). Offered evidence cannot enroll a key.

The new `nanda.disclosure-manifest/1` source signature binds control plane,
owner/tenant/subject, source and destination native agents, source/subject key
revisions, separate disclosure task, exact artifact digest, both policy revisions,
a 64-hex nonce, issue time and expiry (at most five minutes). New signatures use
the explicit domain, a zero byte and RFC8785 JSON. They do not relabel signed
`towns.*` objects or native renderer/run tokens.

A separate `nanda.disclosure-approval/1` subject signature binds the manifest
body digest, artifact digest, nonce, subject revision and a narrower/equal lease.
Native owner authentication alone cannot manufacture this approval. Registering
it does not import anything. Signed withdrawal is terminal; its tombstone is
retained even if it arrives before registration. Owner-marked `disputed` or
`withdrawn` document tasks are terminal too. Current checks use this same durable
journal, not the status embedded in an exported historical package.

Both peers need independently owner-configured signed LOCP transfer policies.
Native code verifies their authority signatures and current dates/leases, then
replays the selected MRR grammar over facts derived from the verified manifest
and accepted artifact. Required conditions include unit quantity and successful
explicit redaction; the latter is not automatic PII detection and allows empty
explicit spans. Only `COMPLIANT` permits release/import. Policy hashes, revisions,
facts and traces are bound in signed acceptance. Changed source or destination
policy requires fresh terms/approval; no caller-supplied verdict can override it.

## HTTP API

Owner APIs under `/api/nanda/disclosure` require native user authentication and
`expected_revision` for writes:

- `GET /owner`: owner-only journal/history, including private preparation.
- `POST /configuration`: control-plane UUID and revisioned subject public pin.
- `POST /policy`: native owned agent and revisioned signed transfer policy.
- `POST /consent`: disclosure task and signed approval; returns approval digest.
- `POST /withdrawal`: signed approval and signed withdrawal.
- `POST /status`: terminal document task dispute/withdrawal.

Native agent-state credentials access `/api/nanda/document`:

- `GET /context/{destination_agent_id}`: scoped public pins/policies/revision.
- `POST /prepare`: revision, private preparation task/input and offered output.
- `POST /offer`: revision, preparation task and source-signed manifest.
- `GET /export/{disclosure_task_id}/{approval_digest}`: source-only release.
- `POST /import`: destination-only package and `expected_version=0`.

These routes use the existing private state authentication, peer/agent quotas,
strict JSON extractor and 64-KiB transport bound. Gateway bearers cannot use them.
Context/offer require peers currently owned by the same native user. Export
checks source identity, current consent/task state, both policies, leases and
source/subject keys while holding the owner row lock. Import locks and rechecks
both native peers' ownership/non-deletion along with current journal authority.
Native connector or delegated action permission is not inferred from evidence;
this workflow imports a document and sends no provider effect.

## Atomic import and replay

Within one PostgreSQL transaction import locks the owner authority row, validates
the exact retained package and current authority, locks native peer rows and the
native destination KV entry, applies native encryption/TTL/version rules, and
records the nonce/import version in the owner journal. A failed KV write, signer,
owner write or commit cannot leave a consumed nonce without its imported record.
A reported unknown commit is retried using the identical package and key.

The key is `nanda.disclosure.<disclosure-task-UUID>`. A fresh import requires the
entry to be absent (`expected_version=0`). It never overwrites an existing live
entry. Concurrent identical imports recover one version/nonce. Identical retry
retains the original version and ciphertext, but still checks current authority
and verifies the native row's version and decrypted content. If native KV was
changed, deleted or expired, retry refuses rather than recreating it or resetting
the nonce. Native storage isolation prevents the source agent from reading the
destination's KV. Source private preparation remains in its owner journal.

## Portable evidence and limits

The package contains only the approved redacted artifact, source manifest,
subject approval and signed disclosure acceptance. The acceptance attests the
server's independent private assessment; an offline recipient cannot recompute
redaction without the withheld original. Independently held source/subject/server
pins are required for offline verification. Its result explicitly reports
historical evidence, unavailable current authority and `execution_authorized=false`.
A historical signature remains verifiable after current withdrawal; it cannot
satisfy a new live import.

Optional COSE uses only
`application/vnd.nanda.disclosure+json;version=1` via explicit
`export_disclosure_cose` / `verify_disclosure_cose` methods. The original task
methods still require their original task content type. Cross-type envelopes
refuse. No generic arbitrary-profile switch is exposed.

Cross-control-plane import has no current authority/status adapter and refuses;
a portable package cannot prove its own freshness. This profile does not require
private Test Town log/monitor services, claim distributed consent transactions,
automatically identify PII, implement erasure, or prove a recipient forgets data.
No general legal compliance claim is made. Owner state bounds are 32 preparations,
64 disclosure tasks/policies, 128 consent/withdrawal/import entries and a 2-MiB
extension within ACT's 4-MiB owner cap; exhaustion refuses without replay pruning.

## Verification

Rust reference tests exercise five original redactor outputs and five original
refusals recorded outside OSS, plus explicit new native framing with the original
ARP canonicalizer/signer. The external recorder executes the unchanged content
functions and stdlib imports; it excludes the unused City lexical import. No
lexical ranking or whole original handoff engine parity is claimed. Source hashes,
recorder hash and original MIT notices accompany the data.

Pure and native tests cover Unicode, malformed input, validly signed incorrect
results, separate approval, wrong recipient/artifact, expiry, key/policy changes,
withdrawal before registration, terminal dispute, both failed-write directions,
concurrent import and native KV version replay. Export tests recursively inspect
JSON/base64 and the verified COSE payload for synthetic private canaries and
assert that the retained private preparation remains available only in native
storage. Exact executed commands/results and remaining qualification are recorded
on the contribution PR.
