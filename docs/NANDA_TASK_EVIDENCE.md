# Native task receipts and independent acceptance

An agent's `completed` task state and a valid provider signature do not establish
that the result is correct. This optional native feature checks the existing
`nanda.task-evidence/1` bounded integer-sum profile, retains original evidence,
and exposes acceptance independently of native task state and execution rights.

The implementation uses Rust libraries and routes inside the existing server.
It adds no agent runtime, dispatcher, daemon, Docker topology or database schema.
The optional `nanda-evidence-verify` command runs only when a user invokes it to
verify an exported artifact offline. No Python code or Python CI is needed.

## Existing code reused

- `sm-arp` at `b8fcc0e8def2aaf81e1c29286681a081e3b0b9d7`: selected classical
  self-principal task-exchange, grant, signature, witness, artifact, revision,
  recipient decision and known-dispute/revocation rules. MIT license and
  reference provenance are retained under `nanda/task-evidence/tests/reference`.
- Test Towns `fb9603c39e634c8d5981470d6024c197264aa593` and the original receipt
  adapter `2497f32b3f58a36cf5d542120d4cb79822ee773f`: independent sum assessment
  and original-byte/native-context binding behavior.
- Existing `sm-signing` Rust source and `nanda-evidence-signing`: cryptography,
  JCS and the optional [COSE export contract](NANDA_EVIDENCE_EXPORT.md).
- Native state middleware/repository: scoped credentials, peer/agent budgets,
  encryption, task ownership, optimistic versions and TTL. There is no competing
  task ledger or authentication implementation.

This is a selected task profile, not a complete Rust port of every ARP feature.
Delegated/foreign/PQ receipt profiles and optional receipt fields outside this
profile refuse. Native `did:town`, native canonical JSON, run grants and key-store
work remain separate and unchanged. The operator mapping below binds an existing
native UUID to a purpose-specific receipt key; it does not issue native identities.

## Operator trust inputs

Set `NANDA_EVIDENCE_BINDINGS` to operator-controlled public JSON when starting the
server. Values in this example are placeholders to replace with existing native
agent UUIDs and their independently authenticated receipt public-key identities:

```json
{
  "format": "nanda.task-evidence-bindings/1",
  "revision": "operator-1",
  "agents": [
    {"agent_id": "REQUESTER_NATIVE_UUID", "purpose": "nanda.task-evidence/1", "receipt_did": "REQUESTER_HELD_DID_KEY"},
    {"agent_id": "PROVIDER_NATIVE_UUID", "purpose": "nanda.task-evidence/1", "receipt_did": "PROVIDER_HELD_DID_KEY"}
  ],
  "revocations": []
}
```

Only canonical native UUIDs and strong Ed25519 `did:key` values are accepted.
Duplicate IDs, wrong purposes, unknown fields and malformed configuration refuse.
The `revocations` collection contains explicitly known evidence, not a complete
live feed. No key or trust mapping is taken from a request/artifact or fetched
over the network. An unset variable leaves the feature unmounted; an invalid
configured value makes its authenticated routes unavailable (503).

The mapping's revision must match the task's retained input. Key rotation does
not silently upgrade old attachments: preserve historical trust inputs for
offline verification, and explicitly establish the new task/key context for
new admission. This initial profile uses self-principal keys, not session-key
delegation or an additional key store.

## What the task must retain

The normal task producer creates/holds the request, signed agreement, confirmed
provider delivery and selected receipt references. Before attachment, retain
their pins in the caller-owned native task's existing metadata:

```json
{
  "id": "native-task",
  "contextId": "native-context",
  "metadata": {
    "nanda.task_input": {
      "format": "nanda.task-evidence/1",
      "provider_agent_id": "PROVIDER_NATIVE_UUID",
      "binding_revision": "operator-1",
      "request_digest": "sha256:ORIGINAL_REQUEST_DIGEST",
      "agreement": "sha256:HELD_AGREEMENT_LINK",
      "delivery": "sha256:HELD_SELECTED_DELIVERY_LINK"
    }
  }
}
```

These fields come from the requester's retained task context, not from completion
evidence being offered for verification. The server obtains the requester UUID
from its native credential and the receipt identities from operator configuration.
It checks the task ID/context against native storage. Duplicate known fields,
wrong binding revisions and substituted identities/context refuse. Unrelated
native task fields are preserved without reserialization or numeric conversion.

`nanda_task_evidence::producer` supplies native request, grant/agreement, provider
confirmation, first-delivery and independent recipient-decision helpers using
caller-held signers and stable UUIDv4 receipt IDs. The recipient helper runs the
real assessor before signing acceptance/rejection. It does not execute agents,
provide bidding/brokering, grant platform permission or fetch trust inputs.
The complete native writer workflow reproduces the recorded Python records and
signatures exactly. Other agents can continue producing the same protocol bytes.

## Authenticated API

Every route requires the existing state-scoped agent bearer credential. Session
JWTs, gateway credentials, missing/revoked tokens and another agent's task do not
gain access. A provider's valid receipt does not let it write the requester store.
Native per-agent/peer budgets apply to these routes too.

| Method and path | Contract |
| --- | --- |
| `POST /api/nanda/task-evidence/{task_id}` | Body has padded-base64 `bundle`, `request`, `result`. Requires `If-Match` for the evidence KV version; use `0` for initial admission. |
| `GET /api/nanda/task-evidence/{task_id}` | Original retained capsule JSON bytes, suitable as the exact payload for signed export; ETag carries the evidence version. No stored acceptance claim is trusted. |
| `GET /api/nanda/task-evidence/{task_id}/assessment` | Recompute scoped findings against authorized native context and known operator evidence. |
| `POST /api/nanda/task-evidence/{task_id}/verify-export` | Body has a padded-base64 `artifact`. Verify its signature/inner profile against operator/native pins and require byte equality with the retained capsule. |

The sum request contains 1–128 integers; each input and the final sum fit
±(2^53−1). Parsing follows the existing bounded JSON behavior: mathematically
integral JSON floats normalize to integers, fractional values and booleans do
not become integer inputs, duplicate members refuse, and size/depth/node bounds
apply. Original bytes are still retained and hashed, so a different encoding
does not silently change a held request/artifact digest.

An attachment with verified evidence but an incorrect result is retained for
audit with `correct=false` and `accepted=false`. Required recipient acceptance
must also be present. Supplied disputes, grants, expiry and known revocations are
checked under the selected historical profile. Missing/invalid bindings or
tampered receipts/artifacts refuse before storage. The API never changes the
native completion state or converts evidence into execution permission.

## Storage and concurrency

The capsule lives in the requester's existing encrypted native KV entry
`nanda.task-evidence/{task_id}`. It contains original base64 bundle/request/result
bytes and their task/binding context, without a stored verdict that could override
the assessor. Later task snapshot writes cannot overwrite this separate entry.

Initial admission takes the native parent-task lock, checks its observed version,
then takes the native evidence-entry lock and applies its CAS in the same
Postgres transaction. A parent change returns 412 without storing evidence. A
competing KV write also returns 412 and survives unchanged. An identical retry
is read-only, including recovery with the old initial `If-Match: 0`. Different
existing evidence returns 409; the adapter never overwrites/retries it.

Native owner-level KV writes/deletes and database administration remain outside
this adapter's immutability claim. Native TTL/size limits still apply; task expiry
also prevents reads through these task-evidence routes. This is not permanent
archival, an append-only log, distributed exactly-once execution or proof of
history completeness. Offline results leave current authority and unseen
revocations explicitly unknown.

## Portable verification

Download the capsule bytes without re-encoding them, then sign with the existing
`PinnedKey::export_cose` and the caller's held signer. The server starts no signing
process and stores no private signing key. COSE payloads have a separate 1 MiB
limit; a native capsule within the configured KV cap may still exceed the export
limit and be refused. An offline verifier uses independently
held public operator bindings and expected native task context:

```sh
cargo run --locked -p nanda-task-evidence --bin nanda-evidence-verify -- \
  OPERATOR_BINDINGS.json HELD_TASK.json ARTIFACT.cose
```

`HELD_TASK.json` serializes `native::HeldTask` obtained from authorized task
context. Do not treat a file supplied with the artifact as independent trust.
Exit 0 means accepted under this profile; 3 means verified but unaccepted; 2
means invalid/unsupported evidence, a binding failure or invalid invocation.
Output separates signature verification, task binding and the assessment.

Export contains original inputs/results: the caller controls disclosure. There
is no automatic upload, transparency publication or permission transfer.

## Qualification

Rust reference tests compare 41 actual Python assessor verdicts and reproduce
the Python grant/agreement/witness/delivery/decision signatures from native
writers. They cover signed wrong results, recipient rejection/absence, selected
delivery conflicts, revocation, disputes, numeric limits and timestamp boundaries.
The recorder is external to OSS; source pins, hashes and generation details are
retained with the data. No Python job runs in CI.

Native HTTP tests use real isolated Postgres/Redis/S3 and native credential,
cipher, quota and CAS implementations. They exercise caller isolation,
revoked/wrong-scope credentials, original retention/retry, subsequent task writes,
fresh router reads, exported-artifact verification, oversized data and genuine
concurrent parent/KV transactions. Existing native-state regressions run alongside
them in `Nanda task evidence`. Workload execution in that harness is simulated;
it does not establish live agent-container/provider execution or independent
organizational adoption.

Local qualification also booted the actual main binary against fresh isolated
services, attached/read/re-assessed evidence, verified a signed export in a
separate offline process, terminated/restarted the server with the same database
and operator inputs, and recovered identical capsule bytes and a read-only retry.
That check used the existing simulated workload runtime; it is separate from
the committed HTTP CI harness and does not establish deployed-agent execution.

```sh
cargo test --locked -p nanda-task-evidence -p nanda-evidence-signing -p nanda-records
cargo test --locked -p nasiko-server --test nanda_task_evidence --test agent_state -- --test-threads=1
scripts/nanda/check-hooks.test.sh
scripts/nanda/check-hooks.sh
```

The native embedding uses additional documented sync hooks in `NANDA_PORT.md`;
the hook checker detects their removal. Broader ACT/LOCP enforcement, delegated
tasks, disclosure and automatic instrumentation of every agent task remain
separate contributions.
