"""Bounded extraction of the Test Towns recipient-side integer-sum criterion.

This is a new, explicit NANDA profile, not a reinterpretation of towns.* receipts.
ARP owns receipt validation; this module supplies native task binding and a
concrete independently evaluated criterion. No keys or policy are fetched.
"""

import base64
import copy
import json
from dataclasses import asdict, dataclass
from decimal import Context, Decimal, localcontext

from sm_arp import chain_link, digest, verify_exchange
from sm_arp.bounded_json import loads
from sm_arp.task_acceptance import payload

PROFILE = "nanda.task-evidence/1"
KEY = "nanda.task_evidence"
LIMIT = 1024 * 1024
DESCRIPTION = b"The result is the exact bounded integer sum specified by the task request."


def criteria():
    return [{"id": "exact-sum", "description_digest": digest(DESCRIPTION),
             "verifier": "urn:nanda:exact-integer-sum", "verifier_version": "1", "required": True}]


def encode(value):
    """Transport encoding only; ARP's signature canonicalization is unchanged."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def _need(condition):
    if not condition:
        raise ValueError("task_evidence_binding_refused")


def _bounded(raw):
    _need(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    return loads(raw)


def _request(raw):
    request = _bounded(raw)
    _need(isinstance(request, dict) and set(request) == {"format", "task_id", "context_id", "values"})
    _need(request["format"] == PROFILE)
    for key in ("task_id", "context_id"):
        _need(isinstance(request[key], str) and 0 < len(request[key].encode()) <= 256)
    values = request["values"]
    _need(isinstance(values, list) and 1 <= len(values) <= 128
          and all(type(v) is int and abs(v) <= 2**53 - 1 for v in values))
    # Independent of a provider's Python integer-sum implementation.
    with localcontext(Context(prec=50)):
        expected = int(sum((Decimal(v) for v in values), Decimal(0)))
    _need(abs(expected) <= 2**53 - 1)
    return request, expected


def sum_request(task_id, context_id, values):
    raw = encode({"format": PROFILE, "task_id": task_id, "context_id": context_id, "values": values})
    _request(raw)
    return raw


@dataclass(frozen=True)
class Pins:
    """Independently retained context, never populated from an offered bundle."""

    task_id: str
    context_id: str
    requester_did: str
    provider_did: str
    request_digest: str
    agreement: str
    delivery: str


def assess(bundle_raw, request_raw, result_raw, *, pins, grants, revocations, at=None):
    """Assess supplied historical evidence; this never authorizes an effect.

    at=None checks claimed historical times. An explicit instant additionally
    requests ARP's freshness check; it does not discover unseen revocations.
    """
    verdict = {"format": PROFILE, "evidence_verified": False, "correct": False,
               "accepted": False, "history_complete": "unknown", "current_authority": "unknown",
               "execution_authorized": False, "revocation_scope": "supplied-known-evidence"}
    try:
        _need(isinstance(pins, Pins) and pins.requester_did != pins.provider_did)
        _need(isinstance(grants, dict) and isinstance(revocations, (list, tuple)))
        request, expected = _request(request_raw)
        result, bundle = _bounded(result_raw), _bounded(bundle_raw)
        _need(request["task_id"] == pins.task_id and request["context_id"] == pins.context_id
              and digest(request_raw) == pins.request_digest)
        agreement = payload(bundle["agreement"])
        _need(chain_link(bundle["agreement"]) == pins.agreement
              and agreement["task_id"] == pins.task_id and agreement["task_digest"] == pins.request_digest
              and agreement["criteria"] == criteria()
              and agreement["requester_did"] == agreement["requester_principal_did"]
              == agreement["decision_did"] == pins.requester_did
              and agreement["provider_did"] == agreement["provider_principal_did"] == pins.provider_did)
        selected = [r for r in bundle["deliveries"] if chain_link(r) == pins.delivery]
        _need(len(selected) == 1)
        _need(payload(selected[0])["artifacts"] == [{"id": "result", "digest": digest(result_raw),
              "media_type": "application/json", "size": len(result_raw)}])
        exchange = verify_exchange(bundle, expected_agreement=pins.agreement,
            expected_delivery=pins.delivery, artifacts={digest(result_raw): result_raw},
            grants=grants, revocations=revocations, now=at)
        _need(exchange.ok and exchange.checks["artifacts"] == "verified")
        correct = (isinstance(result, dict) and set(result) == {"sum"}
                   and type(result["sum"]) is int and result["sum"] == expected)
        return {**verdict, "evidence_verified": True, "correct": correct,
                "accepted": exchange.accepted and correct, "exchange": asdict(exchange),
                "task_id": pins.task_id}
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, ArithmeticError, RecursionError):
        return {**verdict, "reason": "invalid_or_untrusted_evidence"}


def attach(client, bundle_raw, request_raw, result_raw, *, pins, grants, revocations, at=None):
    """Attach bytes to an existing native task with its native CAS version.

    The caller supplies an authenticated NasikoStateClient (or the same API).
    Never creates a task, replaces an existing attachment, retries a conflict,
    changes native state, or treats a storage acknowledgement as acceptance.
    Validly signed incorrect/rejected results may be retained for audit.
    """
    assessment = assess(bundle_raw, request_raw, result_raw, pins=pins, grants=grants,
                        revocations=revocations, at=at)
    _need(assessment["evidence_verified"])
    record = client.get_task(pins.task_id)
    _need(record is not None and record.task_id == pins.task_id and record.context_id == pins.context_id)
    body = copy.deepcopy(record.body)
    _need(isinstance(body, dict) and body.get("id") == pins.task_id
          and body.get("contextId") == pins.context_id and type(record.version) is int and record.version > 0)
    metadata = body.setdefault("metadata", {})
    _need(isinstance(metadata, dict))
    envelope = {"format": PROFILE, "bundle": base64.b64encode(bundle_raw).decode(),
                "request": base64.b64encode(request_raw).decode(),
                "result": base64.b64encode(result_raw).decode()}
    if KEY in metadata:
        _need(metadata[KEY] == envelope)
        return assessment  # Identical retry is read-only.
    metadata[KEY] = envelope
    client.put_task(pins.task_id, context_id=record.context_id, state=record.state,
                    body=body, if_match=record.version)
    return assessment
