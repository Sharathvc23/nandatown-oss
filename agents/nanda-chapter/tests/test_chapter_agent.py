"""The chapter agent, with the model injected and no network.

Run:  python -m pytest agents/nanda-chapter/tests -q
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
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

def words(text: str) -> list[str]:
    """How a model streams: a word and the space after it, one piece at a time."""
    return re.findall(r"\S+\s*|\s+", text)


class Model:
    """A streaming model: each answer comes out a word at a time."""

    def __init__(self, answers=("An answer.",)):
        self.answers = list(answers)
        self.calls: list[tuple[str, str]] = []
        self.traces: list[dict] = []
        self.closed = 0

    def __call__(self, system: str, question: str, trace: dict):
        self.calls.append((system, question))
        self.traces.append(trace)
        return self._stream(self.answers[min(len(self.calls), len(self.answers)) - 1])

    async def _stream(self, answer: str):
        try:
            for piece in words(answer):
                yield piece
        finally:
            self.closed += 1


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

SOURCE = {"source": URL + snap.JOIN_PATH, "fetched_at": "2026-12-07T00:00:00Z",
          "facts": {"chapter_name": "@test NANDA Chapter",
                    "chapter_did": "did:key:z6MkTest",
                    "chapter_url": URL},
          "sha256": "a" * 64}


def _unreachable(url):
    raise OSError("no network in tests")


def _live(source=SOURCE, fetch=_unreachable):
    from live_facts import LiveFacts
    return LiveFacts(source, fetch=fetch)


def _deploy_facts(**over):
    return {"source": "deploy_snapshot", "verified_at": "2026-12-07T00:00:00Z",
            "fetched_from": URL + snap.JOIN_PATH, "last_refresh_at": None,
            "last_refresh_error": None, **over}


def _ask(model, body, headers=None):
    main = _load_main()
    app = main.build_app(ChapterAnswerer(SOURCE["facts"], model),
                         main.build_card(SOURCE, "http://agent.test/"), _live())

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
                           "facts_sha256": "a" * 64,
                           "facts": _deploy_facts(),
                           "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736"}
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
            yield  # an async generator, like the router's stream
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


# --- streaming ----------------------------------------------------------------

def pieces(answerer, text):
    async def go():
        return [p async for p in answerer.pieces(text)]
    return run(go())


def test_a_plain_answer_streams_and_joins_to_the_stripped_answer():
    model = Model(["  Join by POST /api/members.  Closed now.   "])
    got = pieces(ChapterAnswerer(FACTS, model), "how do I join?")
    assert len(got) > 1, "a plain answer must arrive in more than one piece"
    assert "".join(got) == "Join by POST /api/members.  Closed now."
    assert all(p.strip() for p in got), "no whitespace-only piece is sent"


def test_a_structured_answer_is_one_piece_even_when_the_model_streams():
    model = Model(["Join by POST /api/members."])
    got = pieces(ChapterAnswerer(FACTS, model),
                 json.dumps({"question": "q?", "request_id": "r"}))
    assert len(got) == 1
    assert json.loads(got[0]) == {"request_id": "r",
                                  "answer": "Join by POST /api/members."}


def test_a_streamed_answer_is_cut_at_the_limit_and_the_model_stream_closed():
    model = Model(["word " * MAX_ANSWER_CHARS])
    got = pieces(ChapterAnswerer(FACTS, model), "q?")
    assert len("".join(got)) == MAX_ANSWER_CHARS
    assert model.closed == 1


def test_a_whitespace_only_stream_is_a_refusal_before_any_piece():
    with pytest.raises(Refusal):
        pieces(ChapterAnswerer(FACTS, Model(["   \n  "])), "q?")


def _sse(app, method: str, text: str, version: str = "1.0") -> list[dict]:
    if version == "1.0":
        message = {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                   "parts": [{"text": text}]}
        headers = {"A2A-Version": "1.0"}
    else:
        message = {"messageId": str(uuid.uuid4()), "role": "user",
                   "kind": "message", "parts": [{"kind": "text", "text": text}]}
        headers = {}
    body = {"jsonrpc": "2.0", "id": 1, "method": method,
            "params": {"message": message}}

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://agent.test") as http:
            resp = await http.post("/", json=body, headers=headers)
            assert resp.headers["content-type"].startswith("text/event-stream")
            return [json.loads(line[5:]) for line in resp.text.splitlines()
                    if line.startswith("data:")]

    return run(go())


def _app(model):
    main = _load_main()
    return main.build_app(ChapterAnswerer(FACTS, model),
                          main.build_card({"facts": FACTS}, "http://agent.test/"))


def test_the_card_says_it_streams():
    out = _wire(Model(), "q?")
    assert out["card"]["capabilities"]["streaming"] is True


def test_over_a2a_a_streaming_request_gets_the_answer_in_appended_chunks():
    answer = "Admission is closed while the chapter is built."
    events = [e["result"] for e in _sse(_app(Model([answer])),
                                        "SendStreamingMessage", "can I join?")]
    chunks = [e["artifactUpdate"] for e in events if "artifactUpdate" in e]
    assert len(chunks) == len(words(answer)) > 1
    assert len({c["artifact"]["artifactId"] for c in chunks}) == 1
    assert [bool(c.get("append")) for c in chunks] == [False] + [True] * (len(chunks) - 1)
    assert [bool(c.get("lastChunk")) for c in chunks] == [False] * (len(chunks) - 1) + [True]
    assert "".join(c["artifact"]["parts"][0]["text"] for c in chunks) == answer
    assert events[-1]["statusUpdate"]["status"]["state"] == "TASK_STATE_COMPLETED"


def test_a2a_0_3_message_stream_streams_too():
    answer = "Admission is closed while the chapter is built."
    events = [e["result"] for e in _sse(_app(Model([answer])), "message/stream",
                                        "can I join?", version="0.3")]
    chunks = [e for e in events if e.get("kind") == "artifact-update"]
    assert len(chunks) > 1
    assert "".join(c["artifact"]["parts"][0]["text"] for c in chunks) == answer
    assert chunks[-1].get("lastChunk") is True
    assert events[-1]["status"]["state"] == "completed"


def test_a_non_streaming_request_still_gets_one_whole_part():
    # Path reads the first text part as the answer: streaming must not split it.
    answer = "Admission is closed while the chapter is built."
    task = _wire(Model([answer]), "can I join?")["rpc"]["result"]["task"]
    [artifact] = task["artifacts"]
    assert [p["text"] for p in artifact["parts"]] == [answer]


def test_a_refusal_over_a_stream_is_rejected_with_no_chunk():
    events = [e["result"] for e in _sse(_app(Model()), "SendStreamingMessage", "   ")]
    assert not [e for e in events if "artifactUpdate" in e]
    assert events[-1]["statusUpdate"]["status"]["state"] == "TASK_STATE_REJECTED"


def test_a_stream_cut_by_the_model_ends_failed_not_completed():
    class Dies:
        calls = 0

        async def __call__(self, *a):
            yield "Admission "
            yield "is "
            raise RuntimeError("router dropped the stream")

    events = [e["result"] for e in _sse(_app(Dies()), "SendStreamingMessage", "q?")]
    states = [e["statusUpdate"]["status"]["state"] for e in events if "statusUpdate" in e]
    assert states[-1] == "TASK_STATE_FAILED"
    assert "TASK_STATE_COMPLETED" not in states


def test_the_first_chunk_is_sent_before_the_model_finishes():
    """The point of streaming: a reader sees text while the model is still writing.

    One piece is held back so the last chunk can be marked last, so a piece goes out
    when the next one arrives: one model token behind, never the whole answer.
    """
    from a2a.server.agent_execution import RequestContext
    from a2a.server.context import ServerCallContext
    from a2a.types import Message, Part, Role, SendMessageRequest
    from agent_executor import ChapterExecutor

    release = asyncio.Event()

    class Slow:
        async def __call__(self, *a):
            yield "First "
            yield "second "
            await release.wait()
            yield "third."

    class Queue:
        def __init__(self):
            self.events = []

        async def enqueue_event(self, event):
            self.events.append(event)

    async def go():
        message = Message(message_id="m", role=Role.ROLE_USER, parts=[Part(text="q?")])
        call = ServerCallContext(state={"method": "SendStreamingMessage", "headers": {}})
        context = RequestContext(call_context=call,
                                 request=SendMessageRequest(message=message))
        queue = Queue()
        execution = asyncio.create_task(
            ChapterExecutor(ChapterAnswerer(FACTS, Slow())).execute(context, queue))
        for _ in range(100):
            if any(type(e).__name__ == "TaskArtifactUpdateEvent" for e in queue.events):
                break
            await asyncio.sleep(0.01)
        early = [e for e in queue.events if type(e).__name__ == "TaskArtifactUpdateEvent"]
        release.set()
        await execution
        return early, queue.events

    early, events = run(go())
    assert [e.artifact.parts[0].text for e in early] == ["First"], (
        "the first piece must reach the queue while the model is still blocked")
    chunks = [e for e in events if type(e).__name__ == "TaskArtifactUpdateEvent"]
    assert [c.artifact.parts[0].text for c in chunks] == ["First", " second", " third."]
    assert chunks[-1].last_chunk and not chunks[0].last_chunk


# --- telemetry: the answer span ----------------------------------------------

from opentelemetry import trace as otel_trace  # noqa: E402
from opentelemetry.sdk.trace import TracerProvider  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (  # noqa: E402
    InMemorySpanExporter,
)

import telemetry  # noqa: E402

# The global provider can be set once per process, so the tests share one and clear it.
SPANS = InMemorySpanExporter()
_provider = TracerProvider()
_provider.add_span_processor(SimpleSpanProcessor(SPANS))
otel_trace.set_tracer_provider(_provider)


@pytest.fixture
def spans():
    SPANS.clear()
    yield lambda name="chapter.answer": [s for s in SPANS.get_finished_spans()
                                         if s.name == name]


TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


def test_an_answer_is_one_span_in_the_callers_trace(spans):
    _wire(Model(["Closed."]), "can I join?", headers={"traceparent": TRACEPARENT})
    [span] = spans()
    assert format(span.context.trace_id, "032x") == TRACEPARENT.split("-")[1]
    assert span.attributes["chapter.outcome"] == "answered"
    assert span.attributes["chapter.streaming"] is False
    assert span.attributes["a2a.method"] == "SendMessage"
    assert span.attributes["chapter.chunks"] == 1
    assert span.status.is_ok


def test_a_streamed_answer_span_counts_its_chunks(spans):
    answer = "Admission is closed while the chapter is built."
    _sse(_app(Model([answer])), "SendStreamingMessage", "can I join?")
    [span] = spans()
    assert span.attributes["chapter.streaming"] is True
    assert span.attributes["chapter.chunks"] == len(words(answer))


def test_a_refusal_is_recorded_but_is_not_an_error(spans):
    _wire(Model(), json.dumps({"question": "", "request_id": "r"}))
    [span] = spans()
    assert span.attributes["chapter.outcome"] == span.attributes["chapter.refusal"]
    assert span.status.is_ok


def test_a_model_failure_is_an_error_span_with_the_exception(spans):
    class Dies:
        async def __call__(self, *a):
            raise RuntimeError("router down")
            yield  # an async generator, like the real model

    _wire(Dies(), "q?")
    [span] = spans()
    assert span.attributes["chapter.outcome"] == "model_unavailable"
    assert span.status.status_code == otel_trace.StatusCode.ERROR
    assert [e.name for e in span.events] == ["exception"]


def test_export_is_off_without_an_endpoint(monkeypatch):
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    assert telemetry._exporter_endpoint() is None


def test_an_unshipped_export_protocol_stops_the_agent(monkeypatch):
    # Not a silent fall-back to "no export": the image would look healthy and send nothing.
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
    with pytest.raises(SystemExit, match="grpc"):
        telemetry._exporter_endpoint()


def test_the_runtimes_injected_endpoint_is_used(monkeypatch):
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector:4317")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")
    assert telemetry._exporter_endpoint() == "http://otel-collector:4317"


# --- /mcp: the agent as an MCP server ------------------------------------------

def _mcp(model, *messages, headers=None, method="POST"):
    """Post each message in turn to /mcp; returns the responses."""
    main = _load_main()
    app = main.build_app(ChapterAnswerer(SOURCE["facts"], model),
                         main.build_card(SOURCE, "http://agent.test/"), _live())

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://agent.test") as http:
            if method != "POST":
                return [await http.request(method, "/mcp", headers=headers or {})]
            out = []
            for m in messages:
                kw = {"content": m} if isinstance(m, (bytes, str)) else {"json": m}
                out.append(await http.post(
                    "/mcp", headers={"Accept": "application/json, text/event-stream",
                                     **(headers or {})}, **kw))
            return out

    return run(go())


def _rpc(method, params=None, msg_id=1):
    m = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        m["params"] = params
    return m


INIT = _rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "gateway", "version": "0"}})


def test_mcp_handshake_as_the_gateway_does_it():
    init, note, listed = _mcp(Model(), INIT,
                              {"jsonrpc": "2.0", "method": "notifications/initialized"},
                              _rpc("tools/list", msg_id=2))
    result = init.json()["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["serverInfo"]["description"].startswith("Answers questions about")
    assert "mcp-session-id" not in init.headers  # stateless
    assert init.headers["content-type"].startswith("application/json")
    assert note.status_code == 202 and note.content == b""
    [tool] = listed.json()["result"]["tools"]
    assert tool["name"] == "ask"
    assert tool["inputSchema"]["required"] == ["question"]
    assert tool["annotations"]["readOnlyHint"] is True


def test_mcp_an_unknown_protocol_version_gets_the_newest():
    [init] = _mcp(Model(), _rpc("initialize", {"protocolVersion": "1999-01-01"}))
    assert init.json()["result"]["protocolVersion"] == "2025-06-18"


def test_mcp_ask_answers_through_the_same_answerer_and_names_its_source():
    model = Model(["Admission is closed."])
    [resp] = _mcp(model, _rpc("tools/call", {"name": "ask",
                                             "arguments": {"question": "can I join?"}}),
                  headers={"traceparent": TRACEPARENT})
    result = resp.json()["result"]
    assert result["isError"] is False
    assert result["content"] == [{"type": "text", "text": "Admission is closed."}]
    assert result["structuredContent"] == {
        "answer": "Admission is closed.",
        "chapter": {"name": "@test NANDA Chapter", "did": "did:key:z6MkTest", "url": URL},
        "facts_sha256": "a" * 64,
        "facts": _deploy_facts(),
        "trace_id": TRACEPARENT.split("-")[1]}
    assert model.calls[0][1] == "can I join?"
    assert model.traces == [{"traceparent": TRACEPARENT}]


def test_mcp_ask_is_one_span_in_the_callers_trace(spans):
    _mcp(Model(["Closed."]), _rpc("tools/call", {"name": "ask",
                                                 "arguments": {"question": "q?"}}),
         headers={"traceparent": TRACEPARENT})
    [span] = spans()
    assert format(span.context.trace_id, "032x") == TRACEPARENT.split("-")[1]
    assert span.attributes["a2a.method"] == "tools/call"
    assert span.attributes["chapter.outcome"] == "answered"


@pytest.mark.parametrize("arguments", [
    None, {}, {"question": ""}, {"question": 3}, {"question": "q?", "extra": 1},
    {"question": "q" * (MAX_QUESTION_CHARS + 1)},
])
def test_mcp_bad_arguments_are_invalid_params_without_a_model_call(arguments):
    model = Model()
    [resp] = _mcp(model, _rpc("tools/call", {"name": "ask", "arguments": arguments}))
    assert resp.json()["error"]["code"] == -32602
    assert model.calls == []


def test_mcp_a_model_failure_is_a_tool_error_not_a_protocol_error(spans):
    class Broken:
        async def __call__(self, *a):
            raise RuntimeError("router said no")
            yield
    [resp] = _mcp(Broken(), _rpc("tools/call", {"name": "ask",
                                                "arguments": {"question": "q?"}}))
    assert resp.json()["result"] == {
        "content": [{"type": "text", "text": "model_unavailable"}], "isError": True}
    [span] = spans()
    assert span.status.status_code == otel_trace.StatusCode.ERROR


@pytest.mark.parametrize("message,code", [
    (_rpc("tools/call", {"name": "delete_everything", "arguments": {}}), -32602),
    (_rpc("resources/list"), -32601),
    (b"not json", -32700),
    ({"jsonrpc": "1.0", "id": 1, "method": "ping"}, -32600),
    ([_rpc("ping")], -32600),
])
def test_mcp_protocol_errors(message, code):
    [resp] = _mcp(Model(), message)
    assert resp.json()["error"]["code"] == code


def test_mcp_ping():
    [resp] = _mcp(Model(), _rpc("ping"))
    assert resp.json() == {"jsonrpc": "2.0", "id": 1, "result": {}}


def test_mcp_has_no_server_stream():
    [resp] = _mcp(Model(), method="GET")
    assert resp.status_code == 405 and resp.headers["allow"] == "POST"


def test_mcp_refuses_a_browser_origin():
    model = Model()
    [resp] = _mcp(model, _rpc("tools/call", {"name": "ask", "arguments": {"question": "q?"}}),
                  headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403
    assert model.calls == []


# --- live facts: the chapter's current signed document, pinned to its did -----

def _pinned_source(key):
    """A deploy-time copy made from a document signed by ``key``."""
    doc = signed_join(key)
    payload = snap.verify_join(doc, URL)
    facts = snap.facts_from(payload)
    return {"source": URL + snap.JOIN_PATH, "fetched_at": "2026-12-07T00:00:00Z",
            "facts": facts, "sha256": snap.facts_sha256(facts)}


def _serving(doc):
    def fetch(url):
        assert url == URL + snap.JOIN_PATH  # only ever the pinned document's URL
        return json.dumps(doc).encode()
    return fetch


def test_live_facts_adopt_a_newer_document_signed_by_the_same_chapter():
    key = Ed25519PrivateKey.generate()
    newer = signed_join(key, admission={"mode": "open"})
    live = _live(_pinned_source(key), _serving(newer))
    assert live.refresh_once() is True
    assert live.current.source == "live"
    assert live.current.facts["admission"] == {"mode": "open"}
    assert live.current.sha256 == snap.facts_sha256(live.current.facts)
    assert live.provenance()["last_refresh_error"] is None


def test_live_facts_keep_the_verified_copy_when_the_chapter_is_unreachable():
    source = _pinned_source(Ed25519PrivateKey.generate())
    live = _live(source)
    assert live.refresh_once() is False
    assert live.current.source == "deploy_snapshot"
    assert live.current.sha256 == source["sha256"]
    assert "no network" in live.provenance()["last_refresh_error"]


def test_live_facts_refuse_a_valid_document_signed_by_another_chapter():
    source = _pinned_source(Ed25519PrivateKey.generate())
    impostor = signed_join(Ed25519PrivateKey.generate(), admission={"mode": "open"})
    live = _live(source, _serving(impostor))
    assert live.refresh_once() is False
    assert live.current.source == "deploy_snapshot"
    assert "not the pinned chapter" in live.provenance()["last_refresh_error"]


def test_live_facts_refuse_a_tampered_document():
    key = Ed25519PrivateKey.generate()
    doc = signed_join(key)
    doc["payload"]["admission"] = {"mode": "open"}  # edited after signing
    live = _live(_pinned_source(key), _serving(doc))
    assert live.refresh_once() is False
    assert "signature does not verify" in live.provenance()["last_refresh_error"]


@pytest.mark.parametrize("body", [b"not json", b"[]", json.dumps({"payload": 1}).encode()])
def test_live_facts_refuse_malformed_documents_without_raising(body):
    live = _live(_pinned_source(Ed25519PrivateKey.generate()), lambda url: body)
    assert live.refresh_once() is False
    assert live.current.source == "deploy_snapshot"


def test_live_facts_refuse_a_snapshot_without_a_join_url_or_did():
    from live_facts import LiveFacts
    with pytest.raises(ValueError):
        LiveFacts({**SOURCE, "source": "https://elsewhere.example/x.json"})
    with pytest.raises(ValueError):
        LiveFacts({**SOURCE, "facts": {**SOURCE["facts"], "chapter_did": None}})


def test_fetch_refuses_plain_http():
    from live_facts import fetch_https
    with pytest.raises(ValueError):
        fetch_https("http://chapter.example/.well-known/nanda-chapter-join.json")


def test_an_answer_reports_the_copy_it_was_given_even_if_a_refresh_lands_mid_answer():
    key = Ed25519PrivateKey.generate()
    source = _pinned_source(key)
    live = _live(source, _serving(signed_join(key, admission={"mode": "open"})))

    class Racing(Model):
        def __call__(self, system, question, trace):
            live.refresh_once()  # a refresh lands while the model is answering
            return super().__call__(system, question, trace)

    main = _load_main()
    model = Racing(["Closed."])
    app = main.build_app(ChapterAnswerer(lambda: live.current.facts, model),
                         main.build_card(source, "http://agent.test/"), live)

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://agent.test") as http:
            return await http.post("/api/v1/ask", json={"question": "open?"})

    body = run(go()).json()
    assert live.current.source == "live"  # the refresh did land
    assert body["facts"]["source"] == "deploy_snapshot"
    assert body["facts_sha256"] == source["sha256"]
    assert "mode: closed" in model.calls[0][0]  # and the model was given that same copy


def test_a_json_answer_without_traceparent_has_no_trace_id():
    resp = _ask(Model(["Closed."]), {"question": "q?"})
    assert resp.json()["trace_id"] is None
