import base64
import copy
import json
import sys
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import httpx
from sm_arp import (
    Identity, artifact, attach_witness, build_action, chain_link, create_agreement,
    digest, export_bundle, issue_decision, issue_receipt, record_delivery, witness_receipt,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "agents/common"))
from nasiko_state import NasikoStateClient, NasikoStateConflict  # noqa: E402
from nanda_task_evidence import Pins, assess, attach, criteria, encode, sum_request  # noqa: E402


class ExchangeFixture:
    def setUp(self):
        self.requester, self.provider = Identity.generate(), Identity.generate()
        self.request = sum_request("native-task", "native-context", [12, -2, 31])
        self.result = encode({"sum": 41})
        self.bundle = self.exchange(self.result)
        self.pins = Pins("native-task", "native-context", self.requester.did, self.provider.did,
                         digest(self.request), chain_link(self.bundle["agreement"]),
                         chain_link(self.bundle["deliveries"][0]))

    def exchange(self, result, decision="accepted"):
        at = "2026-12-16T00:00:00Z"
        grant = issue_receipt(self.requester, principal_did=self.requester.did, version="arp/0.2",
            issued_at=at, action=build_action(category="authority_granted", human_summary="Agree task.",
                machine_payload={"granted_to_did": self.requester.did,
                    "granted_scope": ["commitment_entered"], "grant_expires_at": "2027-01-01T00:00:00Z"}))
        agreement = create_agreement(self.requester, principal_did=self.requester.did,
            provider_did=self.provider.did, provider_principal_did=self.provider.did,
            task_id="native-task", task_digest=digest(self.request), criteria=criteria(),
            grant_id=grant["receipt_id"], issued_at=at)
        witnessed = witness_receipt(agreement, self.provider, confirm=lambda _: True,
                                   grants={grant["receipt_id"]: grant})
        assert witnessed.ok and attach_witness(agreement, witnessed.witness)
        delivery = record_delivery(self.provider, agreement,
            artifacts=[artifact("result", result, "application/json")], issued_at=at)
        receipt = issue_decision(self.requester, agreement, delivery, decision=decision,
            accepted_artifacts=["result"] if decision == "accepted" else [],
            results=[{"criterion_id": "exact-sum", "status": "pass" if decision == "accepted" else "fail",
                      "evidence_digests": [digest(result)]}], issued_at=at)
        return export_bundle(agreement, deliveries=[delivery], decisions=[receipt], grants=[grant])

    def check(self, **kwargs):
        return assess(kwargs.pop("bundle", encode(self.bundle)), kwargs.pop("request", self.request),
                      kwargs.pop("result", self.result), pins=kwargs.pop("pins", self.pins),
                      grants={}, revocations=(), **kwargs)


class EvidenceTests(ExchangeFixture, unittest.TestCase):
    def test_verified_correct_recipient_accepted(self):
        result = self.check()
        self.assertTrue(result["evidence_verified"] and result["correct"] and result["accepted"])
        self.assertEqual(result["history_complete"], "unknown")
        self.assertEqual(result["current_authority"], "unknown")
        self.assertFalse(result["execution_authorized"])

    def test_signed_wrong_result_even_with_acceptance_claim_is_not_accepted(self):
        self.result = encode({"sum": 42})
        self.bundle = self.exchange(self.result)
        self.pins = replace(self.pins, agreement=chain_link(self.bundle["agreement"]),
                            delivery=chain_link(self.bundle["deliveries"][0]))
        result = self.check()
        self.assertTrue(result["evidence_verified"])
        self.assertTrue(result["exchange"]["accepted"])
        self.assertFalse(result["correct"] or result["accepted"])

    def test_correct_delivery_without_recipient_acceptance_is_not_accepted(self):
        self.bundle["decisions"] = []
        result = self.check()
        self.assertTrue(result["evidence_verified"] and result["correct"])
        self.assertFalse(result["accepted"])

    def test_recipient_rejection_is_preserved(self):
        self.bundle = self.exchange(self.result, decision="rejected")
        self.pins = replace(self.pins, agreement=chain_link(self.bundle["agreement"]),
                            delivery=chain_link(self.bundle["deliveries"][0]))
        result = self.check()
        self.assertTrue(result["correct"])
        self.assertFalse(result["accepted"])
        self.assertEqual(result["exchange"]["state"], "rejected")

    def test_context_pins_cannot_be_substituted(self):
        changes = {"task_id": "other", "context_id": "other", "request_digest": digest(b"other"),
                   "requester_did": Identity.generate().did, "provider_did": Identity.generate().did,
                   "agreement": digest(b"other"), "delivery": digest(b"other")}
        for key, value in changes.items():
            with self.subTest(key=key):
                self.assertFalse(self.check(pins=replace(self.pins, **{key: value}))["accepted"])

    def test_artifact_tampering(self):
        self.assertFalse(self.check(result=b'{"sum":42}')["evidence_verified"])

    def test_signature_tampering(self):
        self.bundle["deliveries"][0]["action"]["human_summary"] = "altered"
        self.assertFalse(self.check()["evidence_verified"])

    def test_held_revocation_and_explicit_freshness_are_enforced(self):
        revocation = issue_receipt(self.requester, principal_did=self.requester.did,
            version="arp/0.2", issued_at="2026-12-15T23:00:00Z",
            action=build_action(category="authority_revoked", human_summary="Revoke task grant.",
                machine_payload={"revokes_receipt_id": self.bundle["grants"][0]["receipt_id"]}))
        verdict = assess(encode(self.bundle), self.request, self.result, pins=self.pins,
                         grants={}, revocations=[revocation])
        self.assertFalse(verdict["evidence_verified"])
        self.assertFalse(self.check(at=datetime(2027, 1, 1, tzinfo=UTC))["evidence_verified"])

    def test_missing_revocation_context_is_not_silently_disabled(self):
        verdict = assess(encode(self.bundle), self.request, self.result, pins=self.pins,
                         grants={}, revocations=None)
        self.assertFalse(verdict["evidence_verified"])

    def test_conflicting_decisions_refused(self):
        delivery = self.bundle["deliveries"][0]
        self.bundle["decisions"].append(issue_decision(self.requester, self.bundle["agreement"],
            delivery, decision="rejected", accepted_artifacts=[],
            results=[{"criterion_id": "exact-sum", "status": "fail", "evidence_digests": [digest(self.result)]}],
            issued_at="2026-12-16T00:00:00Z"))
        self.assertFalse(self.check()["evidence_verified"])

    def test_duplicate_delivery_refused(self):
        self.bundle["deliveries"].append(copy.deepcopy(self.bundle["deliveries"][0]))
        self.assertFalse(self.check()["evidence_verified"])

    def test_malformed_and_oversized_input_refused(self):
        for value in (b"{", b'{"sum":41,"sum":42}', b"x" * (1024 * 1024 + 1), b"[]", b"null"):
            with self.subTest(size=len(value)):
                self.assertFalse(self.check(result=value)["evidence_verified"])

    def test_bool_and_out_of_bounds_arguments_refused(self):
        for values in ([True], [], [2**53], [2**53-1, 1], [0] * 129):
            with self.subTest(values=values[:3]):
                with self.assertRaises(ValueError):
                    sum_request("native-task", "native-context", values)

    def test_signed_boolean_is_not_integer_result(self):
        self.result = b'{"sum":true}'
        self.bundle = self.exchange(self.result)
        self.pins = replace(self.pins, agreement=chain_link(self.bundle["agreement"]),
                            delivery=chain_link(self.bundle["deliveries"][0]))
        self.assertTrue(self.check()["evidence_verified"])
        self.assertFalse(self.check()["correct"])


class NativeStateTests(ExchangeFixture, unittest.TestCase):
    """Real native SDK against a scripted HTTP boundary; no alternate store."""

    def setUp(self):
        super().setUp()
        self.writes = []
        self.record = {"task_id": "native-task", "context_id": "native-context", "state": "completed",
            "body": {"id": "native-task", "contextId": "native-context", "metadata": {"other": 7},
                     "status": {"state": "completed"}, "artifacts": [{"name": "retained"}]},
            "version": 3, "updated_at": "2026-12-16T00:00:00Z", "expires_at": "2026-12-23T00:00:00Z"}
        self.conflict = False
        self.client = NasikoStateClient("http://state.invalid/api/agent-state", "test-agent-only",
                                        transport=httpx.MockTransport(self.route))

    def tearDown(self):
        self.client.close()

    def route(self, request):
        self.assertEqual(request.headers["authorization"], "Bearer test-agent-only")
        if request.url.path.endswith("/register"):
            return httpx.Response(204)
        self.assertTrue(request.url.path.endswith("/tasks/native-task"))
        if request.method == "GET":
            return httpx.Response(200, json=self.record) if self.record else httpx.Response(404)
        self.assertEqual(request.method, "PUT")
        self.assertEqual(request.headers["if-match"], '3')
        if self.conflict:
            return httpx.Response(412, json={"current_version": 4})
        body = json.loads(request.content)
        self.writes.append(body)
        self.record.update(body, version=4)
        return httpx.Response(200, json={"version": 4, "updated_at": self.record["updated_at"], "expires_at": self.record["expires_at"]})

    def save(self):
        return attach(self.client, encode(self.bundle), self.request, self.result,
                      pins=self.pins, grants={}, revocations=())

    def test_attachment_keeps_original_bytes_and_native_state(self):
        self.assertTrue(self.save()["accepted"])
        written = self.writes[0]
        envelope = written["body"]["metadata"]["nanda.task_evidence"]
        self.assertEqual(base64.b64decode(envelope["bundle"]), encode(self.bundle))
        self.assertEqual(base64.b64decode(envelope["request"]), self.request)
        self.assertEqual(base64.b64decode(envelope["result"]), self.result)
        self.assertEqual(written["state"], "completed")
        self.assertEqual(written["body"]["metadata"]["other"], 7)
        self.assertEqual(written["body"]["artifacts"], [{"name": "retained"}])
        self.assertTrue(self.save()["accepted"])
        self.assertEqual(len(self.writes), 1)

    def test_conflict_propagates_without_retry_or_overwrite(self):
        self.conflict = True
        with self.assertRaises(NasikoStateConflict):
            self.save()
        self.assertEqual(self.writes, [])

    def test_missing_or_wrong_native_task_refused(self):
        for record in (None, {**self.record, "context_id": "other"},
                       {**self.record, "body": {"id": "other", "contextId": "native-context"}}):
            self.record = record
            with self.assertRaises(ValueError):
                self.save()
        self.assertEqual(self.writes, [])

    def test_existing_attachment_cannot_be_replaced(self):
        self.record["body"]["metadata"]["nanda.task_evidence"] = {"format": "other"}
        with self.assertRaises(ValueError):
            self.save()
        self.assertEqual(self.writes, [])


if __name__ == "__main__":
    unittest.main()
