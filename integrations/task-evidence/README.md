# Optional task evidence

This package attaches portable ARP agreement/delivery/recipient-decision evidence
to an existing Nandatown task and independently checks one deterministic
criterion: a bounded integer sum. A signed incorrect answer stays unaccepted,
even if the supplied recipient decision claims acceptance.

It extracts the recipient-side criterion and trusted-context checks from
`Sharathvc23/test-towns` at `fb9603c39e634c8d5981470d6024c197264aa593`
(`service/town_service/acceptance.py`, `criteria.py`). Receipt parsing, signatures,
grant and dispute validation use the existing `sm-arp` implementation at
`b8fcc0e8def2aaf81e1c29286681a081e3b0b9d7` (0.9.0rc1). This is an explicitly
versioned `nanda.task-evidence/1` profile; it does not reinterpret `towns.*`
receipts or change native NANDA canonical JSON, identity or authentication.

## Use in an agent

Install this directory with Python 3.11 or later. The optional integration adds
no Rust workspace dependency and runs no background process.

```python
from nanda_task_evidence import Pins, assess, attach, sum_request
from nasiko_state import NasikoStateClient  # existing agents/common SDK

request_raw = sum_request(task_id, context_id, [12, -2, 31])
# Caller-held context from agreement/selected delivery negotiation, not from
# the offered evidence. Retain the exact request bytes and pins independently.
pins = Pins(task_id, context_id, requester_did, provider_did,
            held_request_digest, held_agreement_link, held_delivery_link)
assessment = assess(bundle_raw, request_raw, result_raw, pins=pins,
                    grants=held_grants, revocations=known_revocations)
client = NasikoStateClient.from_env()
if client is None:
    raise RuntimeError("durable state is required for evidence attachment")
try:
    attach(client, bundle_raw, request_raw, result_raw, pins=pins,
           grants=held_grants, revocations=known_revocations)
finally:
    client.close()
```

Use ARP's `create_agreement` with `criteria()` and `digest(request_raw)`, obtain
the provider witness, `record_delivery` with one JSON artifact named `result`,
and `issue_decision` for the recipient's decision. `examples/receipts/task.py`
in the pinned ARP source demonstrates the underlying exchange. This profile's
result object is exactly `{"sum":41}` for the request above. Each input and sum
must fit ±(2^53−1); inputs number 1–128; booleans are refused.

`attach` reads the existing task, checks its ID/context, preserves its body and
native state, and writes metadata `nanda.task_evidence` with the current native
CAS version. It retains the **original bytes** as base64 for bundle, request and
result. An identical retry does no write; a different attachment or native CAS
conflict is refused and never automatically overwritten/retried. The existing
agent token, owner isolation, size limits and task TTL still apply. Do not race a
task writer that performs unconditional writes: coordinate ownership/CAS with
that writer. This is not an append-only ledger or permanent evidence archive.

## Trust and limits

| Result | Meaning |
| --- | --- |
| `evidence_verified` | Supplied receipt/grant/artifact binding and signatures passed ARP verification against held pins. |
| `correct` | An independent Decimal computation matched this exact request. |
| `accepted` | The held delivery has recipient acceptance, verified artifacts and the concrete criterion passes. |
| `history_complete` / `current_authority` | `unknown`: omitted evidence or unseen revocations are not discovered. |
| `execution_authorized` | Always false; evidence is never native platform permission. |

No keys, revocations, artifacts or evaluators are fetched. `revocations` must be
an explicit held collection; `None` cannot disable the check. With `at=None`,
time checks concern claimed historical times; pass an aware datetime to request
ARP freshness checks too. Supplied-known revocations do not prove global
completeness. A self-signed DID/key offered in a bundle is not a trusted pin.
This narrow profile requires self-principal requester/provider and the requester
as decision-maker. Delegated or arbitrary human/model criteria need another
explicit profile. A native agent ID to receipt-key binding must be configured
and authenticated by the operator; this package does not invent that binding or
replace the native identity work in #39.

## Verification

```sh
cd integrations/task-evidence
python3 -m venv .venv
.venv/bin/python -m pip install -r tests/requirements.txt
.venv/bin/python -m unittest discover -s tests -v
```

The 18 tests use real ARP signatures and the real `agents/common` state SDK.
The SDK HTTP boundary is scripted: these tests are not a passing claim for a
running Postgres/control-plane deployment. They cover signed wrong results,
recipient absence/rejection, substituted pins, altered bytes/signatures,
conflicting/duplicate evidence, bounds, revocation/freshness, and CAS conflicts.

Source contribution: Apache-2.0 for this adapter; the external MIT-licensed ARP
dependency retains its own license. No private fixtures, signing seeds, provider
credentials or deployment topology are included.
