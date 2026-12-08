"""``POST /api/v1/ask``: the same answerer, as one JSON request and response.

A webagentica package's remote tool is one JSON POST to a declared endpoint;
it does not speak A2A. This route is that door. It calls the same
``ChapterAnswerer`` the A2A door calls, so the two cannot disagree about what
the chapter says, and it reports which signed facts the answer came from.

    request   {"question": str}
    200       {"answer": str, "chapter": {"name", "did", "url"},
               "facts_sha256": str,
               "facts": {"source": "live" | "deploy_snapshot", "verified_at",
                         "fetched_from", "last_refresh_at", "last_refresh_error"},
               "trace_id": str | null}

``facts_sha256`` and ``facts`` describe the copy of the signed join document
this answer was given; ``trace_id`` is the runtime flow it ran in.
    400/422   {"error": str}   malformed request / refused question
    502       {"error": "model_unavailable"}

The model call carries the inbound ``traceparent``, which the runtime's router
requires, exactly as the A2A door does.
"""

from __future__ import annotations

import json
import logging

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from agent_executor import TRACE_HEADERS
from chapter_answer import MAX_QUESTION_CHARS, ChapterAnswerer, Refusal
from live_facts import LiveFacts, answer_record

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 8192


def ask_route(answerer: ChapterAnswerer, live: LiveFacts) -> Route:

    async def ask(request: Request) -> JSONResponse:
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            return JSONResponse({"error": "request body too large"}, 400)
        try:
            body = json.loads(raw)
        except ValueError:
            return JSONResponse({"error": "request body is not JSON"}, 400)
        if not isinstance(body, dict) or set(body) != {"question"}:
            return JSONResponse(
                {"error": 'the body is exactly {"question": string}'}, 400)
        question = body["question"]
        if not isinstance(question, str) or not question.strip():
            return JSONResponse(
                {"error": "question must be a non-empty string"}, 400)
        if len(question) > MAX_QUESTION_CHARS:
            return JSONResponse(
                {"error": f"question longer than {MAX_QUESTION_CHARS}"
                          " characters"}, 400)
        trace = {k: request.headers[k] for k in TRACE_HEADERS
                 if request.headers.get(k)}
        # The question goes in as plain text: this door has no request_id, so
        # it never touches the A2A door's request_id memory.
        used = live.current  # one copy for the whole answer, even if a refresh lands
        try:
            reply = await answerer.reply(question, trace=trace, facts=used.facts)
        except Refusal as refusal:
            return JSONResponse({"error": str(refusal)}, 422)
        except Exception:  # the model call, through the runtime's router
            logger.exception("model call failed")
            return JSONResponse({"error": "model_unavailable"}, 502)
        return JSONResponse(answer_record(reply.text, used, live, trace))

    return Route("/api/v1/ask", ask, methods=["POST"])
