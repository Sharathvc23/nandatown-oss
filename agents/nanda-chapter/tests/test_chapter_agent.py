"""The chapter agent, with the model injected and no network.

Run:  python -m pytest agents/nanda-chapter/tests -q
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import uuid
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "src"), str(HERE.parent)]

import snapshot_chapter as snap  # noqa: E402
from chapter_answer import (  # noqa: E402
    MAX_ANSWER_CHARS, MAX_QUESTION_CHARS, ChapterAnswerer, Refusal)

URL = "https://chapter.example"
B58 = snap.B58


def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + out


def signed_join(key: Ed25519PrivateKey | None = None, **overrides) -> dict:
    key = key or Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    did = "did:key:z" + b58encode(b"\xed\x01" + pub)
    payload = {"version": "0.7", "chapter_id": "test-chapter",
               "name": "@test NANDA Chapter", "did": did, "public_url": URL,
               "admission": {"mode": "closed"},
               "promises": {"never_asks_for_secrets": True},
               "endpoints": {"health": {"method": "GET", "path": "/health",
                                        "auth": "none"}}}
    payload.update(overrides)
    return {"payload": payload, "signed_by": did,
            "signed_at": "2026-12-07T00:00:00Z",
            "signature": base64.b64encode(
                key.sign(snap.jcs(payload))).decode()}


# --- the join document is verified before anything is taken from it ------

def test_a_signed_join_document_verifies():
    payload = snap.verify_join(signed_join(), URL + "/")
    facts = snap.facts_from(payload)
    assert facts["chapter_name"] == "@test NANDA Chapter"
    assert facts["endpoints"] == {"health": "GET /health (auth: none)"}


def test_a_tampered_payload_is_refused():
    doc = signed_join()
    doc["payload"]["name"] = "@someone else"
    with pytest.raises(ValueError, match="does not verify"):
        snap.verify_join(doc, URL)


def test_a_document_signed_by_another_key_is_refused():
    doc = signed_join()
    other = signed_join()
    doc["signed_by"] = other["signed_by"]
    with pytest.raises(ValueError):
        snap.verify_join(doc, URL)


def test_payload_did_must_be_the_signer():
    key = Ed25519PrivateKey.generate()
    doc = signed_join(key, did="did:key:z6MkSomebodyElse")
    with pytest.raises(ValueError, match="payload.did"):
        snap.verify_join(doc, URL)


def test_a_document_served_from_another_url_is_refused():
    with pytest.raises(ValueError, match="public_url"):
        snap.verify_join(signed_join(), "https://mirror.example")


def test_a_document_without_the_secrets_promise_is_refused():
    with pytest.raises(ValueError, match="secrets"):
        snap.verify_join(signed_join(promises={}), URL)


def test_the_checked_in_snapshot_still_verifies():
    data = json.loads((HERE.parent / "src" / "chapter.json").read_text())
    payload = snap.verify_join(data["join_document"],
                               data["facts"]["chapter_url"])
    assert snap.facts_from(payload) == data["facts"]
    import hashlib
    assert hashlib.sha256(snap.jcs(data["facts"])).hexdigest() \
        == data["sha256"]


# --- the answerer ----------------------------------------------------------

class Model:
    def __init__(self, answers=("An answer.",)):
        self.answers = list(answers)
        self.calls: list[tuple[str, str]] = []
        self.traces: list[dict] = []

    async def __call__(self, system: str, question: str, trace: dict) -> str:
        self.calls.append((system, question))
        self.traces.append(trace)
        return self.answers[min(len(self.calls), len(self.answers)) - 1]


FACTS = {"chapter_name": "@test NANDA Chapter"}


def run(coro):
    return asyncio.run(coro)


def test_plain_text_in_plain_text_out_and_facts_in_the_prompt():
    model = Model()
    reply = run(ChapterAnswerer(FACTS, model).reply("  who are you? "))
    assert (reply.text, reply.structured) == ("An answer.", False)
    system, question = model.calls[0]
    assert question == "who are you?"
    assert "@test NANDA Chapter" in system


def test_a_request_id_is_answered_once():
    model = Model(["first", "second"])
    a = ChapterAnswerer(FACTS, model)
    ask = json.dumps({"question": "q?", "request_id": "r1"})
    one, two = run(a.reply(ask)), run(a.reply(ask))
    assert json.loads(one.text) == {"request_id": "r1", "answer": "first"}
    assert one == two
    assert len(model.calls) == 1


def test_a_request_id_reused_for_another_question_is_refused():
    a = ChapterAnswerer(FACTS, Model())
    run(a.reply(json.dumps({"question": "q?", "request_id": "r1"})))
    with pytest.raises(Refusal, match="different"):
        run(a.reply(json.dumps({"question": "other?", "request_id": "r1"})))


@pytest.mark.parametrize("body", [
    {"question": "", "request_id": "r"},
    {"question": 3, "request_id": "r"},
    {"question": "q?", "request_id": ""},
    {"question": "q?"},
])
def test_malformed_structured_requests_are_refused(body):
    with pytest.raises(Refusal):
        run(ChapterAnswerer(FACTS, Model()).reply(json.dumps(body)))


def test_bounds():
    a = ChapterAnswerer(FACTS, Model(["x" * (MAX_ANSWER_CHARS + 50)]))
    with pytest.raises(Refusal):
        run(a.reply("q" * (MAX_QUESTION_CHARS + 1)))
    with pytest.raises(Refusal):
        run(a.reply("   "))
    assert len(run(a.reply("q?")).text) == MAX_ANSWER_CHARS
    with pytest.raises(Refusal, match="no answer"):
        run(ChapterAnswerer(FACTS, Model(["  "])).reply("q?"))


def test_remembered_request_ids_are_bounded():
    a = ChapterAnswerer(FACTS, Model(), remembered=2)
    for i in range(3):
        run(a.reply(json.dumps({"question": f"q{i}", "request_id": f"r{i}"})))
    # r0 was forgotten, so it may now bind to a new question
    run(a.reply(json.dumps({"question": "new", "request_id": "r0"})))


# --- over the wire: A2A JSON-RPC against the real app ----------------------

async def _send(app, text: str, extra_parts=(), headers=None) -> dict:
    body = {"jsonrpc": "2.0", "id": 1, "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()),
                                   "role": "ROLE_USER",
                                   "parts": [{"text": text}, *extra_parts]}}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://agent.test") as http:
        card = (await http.get("/.well-known/agent-card.json")).json()
        resp = await http.post("/", json=body,
                               headers={"A2A-Version": "1.0", **(headers or {})})
    return {"card": card, "rpc": resp.json()}


def _load_main():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "__main__agent", HERE.parent / "src" / "__main__.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _wire(model, text, **kw):
    main = _load_main()
    snapshot = {"facts": FACTS, "sha256": "0" * 64}
    app = main.build_app(ChapterAnswerer(FACTS, model),
                         main.build_card(snapshot, "http://agent.test/"))
    return run(_send(app, text, **kw))


def test_over_a2a_a_question_gets_one_answer_artifact():
    out = _wire(Model(["Join by POST /api/members."]),
                json.dumps({"question": "how do I join?",
                            "request_id": "r-1"}))
    assert out["card"]["skills"][0]["id"] == "answer"
    task = out["rpc"]["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED"
    [artifact] = task["artifacts"]
    assert artifact["name"] == "answer"
    assert json.loads(artifact["parts"][0]["text"]) == {
        "request_id": "r-1", "answer": "Join by POST /api/members."}


def test_over_a2a_a_refusal_is_a_rejected_task_without_an_answer():
    out = _wire(Model(), json.dumps({"question": "", "request_id": "r"}))
    task = out["rpc"]["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_REJECTED"
    assert not task.get("artifacts")


# The runtime's ingress appends its own parts (the current time, org policy) after the
# caller's, and may fold earlier turns into the first part ahead of a marker. Both are what
# nasiko's agent_proxy really sends; a structured request must survive them.
RUNTIME_PARTS = [{"text": "## Current time\n\n2026-12-07T22:30:00Z"},
                 {"text": "## Organization Policy\n\nBe brief."}]


def test_runtime_appended_parts_do_not_reach_the_question():
    model = Model(["Closed admission."])
    out = _wire(model, json.dumps({"question": "can I join?",
                                   "request_id": "r-2"}),
                extra_parts=RUNTIME_PARTS)
    task = out["rpc"]["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED"
    assert json.loads(task["artifacts"][0]["parts"][0]["text"])["request_id"] == "r-2"
    assert model.calls[0][1] == "can I join?"


def test_history_glue_is_cut_at_the_marker():
    model = Model()
    glued = ("User: earlier question\nAgent: earlier answer"
             "\n\nCurrent message: " + json.dumps({"question": "now?",
                                                    "request_id": "r-3"}))
    out = _wire(model, glued)
    assert out["rpc"]["result"]["task"]["status"]["state"] == "TASK_STATE_COMPLETED"
    assert model.calls[0][1] == "now?"


def test_inbound_trace_context_is_carried_onto_the_model_call():
    model = Model()
    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    _wire(model, "who runs this chapter?",
          headers={"traceparent": tp, "tracestate": "nasiko=1"})
    assert model.traces == [{"traceparent": tp, "tracestate": "nasiko=1"}]


def test_no_inbound_trace_context_sends_none():
    model = Model()
    _wire(model, "who runs this chapter?")
    assert model.traces == [{}]


def test_facts_are_rendered_as_quotable_lines():
    from chapter_answer import system_prompt
    prompt = system_prompt({
        "signing": {"canonical": "{METHOD}:{url_path}:{body}:{agent_id}"
                                 ":{timestamp}:{nonce}"},
        "endpoints": {"register": "POST /api/members (auth: none)"},
        "profiles": ["core", "member"]})
    assert ("signing.canonical: {METHOD}:{url_path}:{body}:{agent_id}"
            ":{timestamp}:{nonce}") in prompt
    assert "endpoints.register: POST /api/members (auth: none)" in prompt
    assert "profiles: core, member" in prompt


def test_a2a_0_3_message_send_is_answered_too():
    main = _load_main()
    model = Model(["Closed admission."])
    app = main.build_app(ChapterAnswerer(FACTS, model),
                         main.build_card({"facts": FACTS}, "http://agent.test/"))
    body = {"jsonrpc": "2.0", "id": 1, "method": "message/send",
            "params": {"message": {"messageId": "m-03", "role": "user",
                                   "kind": "message",
                                   "parts": [{"kind": "text", "text": json.dumps(
                                       {"question": "q?", "request_id": "r-03"})}]}}}

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://agent.test") as http:
            return (await http.post("/", json=body)).json()

    task = run(go())["result"]
    assert task["status"]["state"] == "completed"
    [artifact] = task["artifacts"]
    assert json.loads(artifact["parts"][0]["text"]) == {
        "request_id": "r-03", "answer": "Closed admission."}


# --- the JSON door webagentica's remote tool calls ---------------------------

SOURCE = {"facts": {"chapter_name": "@test NANDA Chapter",
                    "chapter_did": "did:key:z6MkTest",
                    "chapter_url": URL},
          "sha256": "a" * 64}


def _ask(model, body, headers=None):
    main = _load_main()
    app = main.build_app(ChapterAnswerer(SOURCE["facts"], model),
                         main.build_card(SOURCE, "http://agent.test/"), SOURCE)

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://agent.test") as http:
            kw = {"content": body} if isinstance(body, (bytes, str)) \
                else {"json": body}
            return await http.post("/api/v1/ask", headers=headers or {}, **kw)

    return run(go())


def test_json_ask_answers_and_names_its_signed_source():
    model = Model(["Admission is closed."])
    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    resp = _ask(model, {"question": "can I join?"}, {"traceparent": tp})
    assert resp.status_code == 200
    assert resp.json() == {"answer": "Admission is closed.",
                           "chapter": {"name": "@test NANDA Chapter",
                                       "did": "did:key:z6MkTest",
                                       "url": URL},
                           "facts_sha256": "a" * 64}
    assert model.calls[0][1] == "can I join?"
    assert model.traces == [{"traceparent": tp}]


@pytest.mark.parametrize("body", [
    b"not json", {"question": ""}, {"question": 3},
    {"question": "q?", "request_id": "r"}, ["q?"],
    {"question": "q" * (MAX_QUESTION_CHARS + 1)},
])
def test_json_ask_refuses_malformed_requests_without_a_model_call(body):
    model = Model()
    resp = _ask(model, body)
    assert resp.status_code == 400
    assert "error" in resp.json()
    assert model.calls == []


def test_json_ask_reports_a_model_failure_as_502():
    class Broken:
        async def __call__(self, *a):
            raise RuntimeError("router said no")
    resp = _ask(Broken(), {"question": "q?"})
    assert (resp.status_code, resp.json()) == (502, {"error": "model_unavailable"})


def test_json_ask_is_not_mounted_without_a_source():
    main = _load_main()
    app = main.build_app(ChapterAnswerer(FACTS, Model()),
                         main.build_card({"facts": FACTS}, "http://agent.test/"))

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://agent.test") as http:
            return await http.post("/api/v1/ask", json={"question": "q?"})

    assert run(go()).status_code in (404, 405)
