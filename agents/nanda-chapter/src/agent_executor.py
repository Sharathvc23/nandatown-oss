"""The A2A side of the chapter agent: one completed task, one artifact.

A streaming request (``SendStreamingMessage`` / ``message/stream``) gets the answer as
it is produced: one artifact, sent as appended chunks, the last marked ``last_chunk``.
Any other request gets the same artifact in one piece. The two are kept apart because
the readers differ: the runtime joins every streamed artifact text it sees (it does not
honour ``append=false`` as a replace), while a non-streaming reader such as NANDA Town's
Path takes the first text part of the stored artifact as the answer. A stream that ended
with one whole replacement chunk would be read twice by the first; a stored artifact of
many parts would be read as its first chunk by the second.
"""

from __future__ import annotations

import logging
import os
import uuid

from a2a.helpers import (
    new_task_from_user_message,
    new_text_artifact_update_event,
    new_text_status_update_event,
)
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types import TaskState
from openai import AsyncOpenAI
from opentelemetry.trace import Status, StatusCode

from chapter_answer import ChapterAnswerer, Refusal
from telemetry import answer_span

logger = logging.getLogger(__name__)

# The runtime's history glue (orchestrator session_history): earlier turns, then this
# marker, then the caller's current message, all in the first text part.
HISTORY_MARKER = "\n\nCurrent message: "
# W3C trace context. The runtime's router refuses a model call without the traceparent of
# the flow it serves, so the inbound one is carried onto the model call.
TRACE_HEADERS = ("traceparent", "tracestate")
# The JSON-RPC methods that ask for a stream, in A2A 1.x and 0.3 spelling. The SDK puts
# the method on the call context for both dialects.
STREAMING_METHODS = frozenset({"SendStreamingMessage", "message/stream"})


def is_streaming(context: RequestContext) -> bool:
    call = context.call_context
    return bool(call) and call.state.get("method") in STREAMING_METHODS


def caller_text(message) -> str:
    """The caller's own words: the first text part, after any history glue.

    The runtime appends its own parts after the caller's (the current time, org policy),
    and may prepend earlier turns inside the first part. Joining every part, as
    ``RequestContext.get_user_input`` does, would hand those to the question parser, and a
    structured request would stop being JSON. This agent answers one question from fixed
    facts, so it reads only what the caller sent.
    """
    for part in getattr(message, "parts", ()):
        if part.WhichOneof("content") == "text":
            text = part.text
            return text.rsplit(HISTORY_MARKER, 1)[-1]
    return ""


def trace_context(context: RequestContext) -> dict[str, str]:
    call = context.call_context
    headers = (call.state.get("headers") if call else None) or {}
    lowered = {str(k).lower(): v for k, v in headers.items()}
    return {k: lowered[k] for k in TRACE_HEADERS if lowered.get(k)}


def router_model() -> "callable":
    """A model call through the runtime's LLM router, and nowhere else."""
    base_url = os.environ.get("OPENAI_BASE_URL")
    if not base_url:
        raise SystemExit("OPENAI_BASE_URL is unset: this agent only talks"
                         " to a model through the runtime's router")
    client = AsyncOpenAI(api_key=os.environ["OPENAI_API_KEY"],
                         base_url=base_url)
    model = os.environ.get("OPENAI_MODEL", "").strip()
    if not model:
        raise SystemExit("OPENAI_MODEL is unset: the runtime injects the"
                         " router's default model at deploy")

    async def ask(system: str, question: str,
                  trace: dict[str, str] | None = None):
        stream = await client.chat.completions.create(
            model=model, max_tokens=600, extra_headers=trace or None,
            stream=True,
            messages=[{"role": "system", "content": system},
                      {"role": "user", "content": question}])
        async for chunk in stream:
            delta = chunk.choices[0].delta if chunk.choices else None
            if delta is not None and delta.content:
                yield delta.content

    return ask


class ChapterExecutor(AgentExecutor):
    def __init__(self, answerer: ChapterAnswerer):
        self._answerer = answerer

    async def execute(self, context: RequestContext,
                      event_queue: EventQueue) -> None:
        task = context.current_task
        if task is None:
            task = new_task_from_user_message(context.message)
            await event_queue.enqueue_event(task)
        text, trace = caller_text(context.message), trace_context(context)
        streaming = is_streaming(context)
        method = context.call_context.state.get("method") if context.call_context else None
        with answer_span(trace, streaming=streaming, method=method) as span:
            state, note = await self._answer(task, text, trace, streaming,
                                             event_queue, span)
            span.set_attribute("chapter.outcome", note)
        await event_queue.enqueue_event(new_text_status_update_event(
            task_id=task.id, context_id=task.context_id, state=state, text=note))

    async def _answer(self, task, text: str, trace: dict[str, str], streaming: bool,
                      event_queue: EventQueue, span) -> tuple[TaskState, str]:
        try:
            if streaming:
                chunks = await self._stream(task, text, trace, event_queue)
            else:
                reply = await self._answerer.reply(text, trace=trace)
                await event_queue.enqueue_event(new_text_artifact_update_event(
                    task_id=task.id, context_id=task.context_id,
                    name="answer", text=reply.text))
                chunks = 1
        except Refusal as refusal:
            # Every refusal is raised before the first piece, so nothing was sent.
            # A refusal is the agent working as designed, not an error.
            span.set_attribute("chapter.refusal", str(refusal))
            return TaskState.TASK_STATE_REJECTED, str(refusal)
        except Exception as exc:
            # The model call, through the runtime's router. A stream cut part way leaves
            # what was sent; the task says it failed rather than looking complete.
            logger.exception("model call failed")
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, "model_unavailable"))
            return TaskState.TASK_STATE_FAILED, "model_unavailable"
        span.set_attribute("chapter.chunks", chunks)
        return TaskState.TASK_STATE_COMPLETED, "answered"

    async def _stream(self, task, text: str, trace: dict[str, str],
                      event_queue: EventQueue) -> int:
        """Send the answer as appended chunks of one artifact.

        One piece is held back so that the final chunk can carry ``last_chunk``: an extra
        empty closing chunk would add an empty part to the stored artifact.
        """
        artifact_id = str(uuid.uuid4())
        held: str | None = None
        first = True
        sent = 0

        async def send(piece: str, last: bool) -> None:
            nonlocal first, sent
            await event_queue.enqueue_event(new_text_artifact_update_event(
                task_id=task.id, context_id=task.context_id, name="answer",
                text=piece, append=not first, last_chunk=last,
                artifact_id=artifact_id))
            first = False
            sent += 1

        async for piece in self._answerer.pieces(text, trace=trace):
            if held is not None:
                await send(held, last=False)
            held = piece
        # pieces() yields at least one piece or raises a Refusal.
        assert held is not None
        await send(held, last=True)
        return sent

    async def cancel(self, context: RequestContext,
                     event_queue: EventQueue) -> None:
        pass
