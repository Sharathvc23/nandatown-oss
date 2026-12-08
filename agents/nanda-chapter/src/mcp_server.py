"""``/mcp``: the chapter agent as an MCP server, so the runtime's gateway can list it.

Streamable HTTP, stateless: every request is one JSON-RPC message ``POST``ed to
``/mcp`` and answered with one ``application/json`` body; no session id is issued
and there is no server-to-client stream (``GET`` is ``405``, which the transport
allows). That is the shape the runtime's MCP gateway already speaks to remote
servers.

One tool, ``ask``. It calls the same ``ChapterAnswerer`` the A2A door and the JSON
door call, so the three cannot disagree about what the chapter says, and its result
names the signed facts the answer came from.

Errors follow the MCP split: a malformed message, an unknown method or an unknown
tool is a JSON-RPC error; a question the agent refuses, or a model call that fails,
is a tool result with ``isError`` set, because the caller asked a valid question and
the answer is that it could not be answered.

Reached from outside only through the runtime's ingress
(``/api/agents/<id>/mcp``), which authenticates the caller and opens the flow whose
``traceparent`` the router requires before it will make a model call.
"""

from __future__ import annotations

import json
import logging

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from opentelemetry.trace import Status, StatusCode

from agent_executor import TRACE_HEADERS
from chapter_answer import MAX_QUESTION_CHARS, ChapterAnswerer, Refusal
from telemetry import answer_span

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 8192
# Newest first; a client asking for any of these gets it, anything else gets the newest.
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26")
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602

ASK_TOOL = {
    "name": "ask",
    "title": "Ask the chapter",
    "description": ("Answer a question about this NANDA chapter from its own signed,"
                    " public documents. Plain-text answer of at most 150 words."),
    "inputSchema": {
        "type": "object",
        "properties": {"question": {"type": "string", "minLength": 1,
                                    "maxLength": MAX_QUESTION_CHARS}},
        "required": ["question"],
        "additionalProperties": False,
    },
    "annotations": {"readOnlyHint": True, "destructiveHint": False,
                    "idempotentHint": False, "openWorldHint": False},
}


def _error(msg_id, code: int, message: str, status: int = 200) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": msg_id,
                         "error": {"code": code, "message": message}}, status)


def _result(msg_id, result: dict) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": msg_id, "result": result})


def _tool_error(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def mcp_route(answerer: ChapterAnswerer, source: dict, version: str) -> Route:
    facts = source.get("facts") or {}
    name = facts.get("chapter_name") or "NANDA chapter"
    chapter = {"name": facts.get("chapter_name"), "did": facts.get("chapter_did"),
               "url": facts.get("chapter_url")}
    facts_sha256 = source.get("sha256")
    server_info = {"name": "nanda-chapter", "title": f"{name} agent",
                   "version": version,
                   "description": (f"Answers questions about {name} from the"
                                   " chapter's own signed, public documents.")}

    async def call_ask(arguments, trace: dict[str, str]) -> dict:
        if (not isinstance(arguments, dict) or set(arguments) != {"question"}
                or not isinstance(arguments["question"], str)):
            raise ValueError('arguments are exactly {"question": string}')
        question = arguments["question"]
        if not question.strip() or len(question) > MAX_QUESTION_CHARS:
            raise ValueError("question must be a non-empty string of at most"
                             f" {MAX_QUESTION_CHARS} characters")
        with answer_span(trace, streaming=False, method="tools/call") as span:
            try:
                reply = await answerer.reply(question, trace=trace)
            except Refusal as refusal:
                span.set_attribute("chapter.outcome", str(refusal))
                return _tool_error(str(refusal))
            except Exception as exc:  # the model call, through the runtime's router
                logger.exception("model call failed")
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, "model_unavailable"))
                span.set_attribute("chapter.outcome", "model_unavailable")
                return _tool_error("model_unavailable")
            span.set_attribute("chapter.outcome", "answered")
        return {"content": [{"type": "text", "text": reply.text}],
                "structuredContent": {"answer": reply.text, "chapter": chapter,
                                      "facts_sha256": facts_sha256},
                "isError": False}

    async def mcp(request: Request) -> Response:
        if request.method != "POST":
            # No server-to-client stream; the transport allows a 405 here.
            return Response(status_code=405, headers={"Allow": "POST"})
        if request.headers.get("origin"):
            # The only clients are servers (the gateway); a browser origin is refused,
            # which is the transport's required defence against DNS rebinding.
            return _error(None, INVALID_REQUEST, "browser origins are not served", 403)
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            return _error(None, INVALID_REQUEST, "request body too large", 413)
        try:
            msg = json.loads(raw)
        except ValueError:
            return _error(None, PARSE_ERROR, "request body is not JSON", 400)
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" \
                or not isinstance(msg.get("method"), str):
            return _error(None, INVALID_REQUEST, "one JSON-RPC 2.0 message per request", 400)
        method, params = msg["method"], msg.get("params") or {}
        if "id" not in msg:
            # A notification (notifications/initialized, cancelled, ...): nothing to say.
            return Response(status_code=202)
        msg_id = msg["id"]
        if method == "initialize":
            asked = params.get("protocolVersion")
            return _result(msg_id, {
                "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": server_info})
        if method == "ping":
            return _result(msg_id, {})
        if method == "tools/list":
            return _result(msg_id, {"tools": [ASK_TOOL]})
        if method == "tools/call":
            if params.get("name") != ASK_TOOL["name"]:
                return _error(msg_id, INVALID_PARAMS, f"unknown tool: {params.get('name')!r}")
            trace = {k: request.headers[k] for k in TRACE_HEADERS if request.headers.get(k)}
            try:
                return _result(msg_id, await call_ask(params.get("arguments"), trace))
            except ValueError as bad:
                return _error(msg_id, INVALID_PARAMS, str(bad))
        return _error(msg_id, METHOD_NOT_FOUND, f"method not found: {method}")

    return Route("/mcp", mcp, methods=["POST", "GET", "DELETE"])
