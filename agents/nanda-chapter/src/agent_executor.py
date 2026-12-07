"""The A2A side of the chapter agent: one completed task, one artifact."""

from __future__ import annotations

import logging
import os

from a2a.helpers import (
    new_task_from_user_message,
    new_text_artifact_update_event,
    new_text_status_update_event,
)
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types import TaskState
from openai import AsyncOpenAI

from chapter_answer import ChapterAnswerer, Refusal

logger = logging.getLogger(__name__)

# The runtime's history glue (orchestrator session_history): earlier turns, then this
# marker, then the caller's current message, all in the first text part.
HISTORY_MARKER = "\n\nCurrent message: "
# W3C trace context. The runtime's router refuses a model call without the traceparent of
# the flow it serves, so the inbound one is carried onto the model call.
TRACE_HEADERS = ("traceparent", "tracestate")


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
                  trace: dict[str, str] | None = None) -> str:
        resp = await client.chat.completions.create(
            model=model, max_tokens=400, extra_headers=trace or None,
            messages=[{"role": "system", "content": system},
                      {"role": "user", "content": question}])
        return resp.choices[0].message.content or ""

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
        try:
            reply = await self._answerer.reply(caller_text(context.message),
                                               trace=trace_context(context))
        except Refusal as refusal:
            await event_queue.enqueue_event(new_text_status_update_event(
                task_id=task.id, context_id=task.context_id,
                state=TaskState.TASK_STATE_REJECTED, text=str(refusal)))
            return
        await event_queue.enqueue_event(new_text_artifact_update_event(
            task_id=task.id, context_id=task.context_id,
            name="answer", text=reply.text))
        await event_queue.enqueue_event(new_text_status_update_event(
            task_id=task.id, context_id=task.context_id,
            state=TaskState.TASK_STATE_COMPLETED, text="answered"))

    async def cancel(self, context: RequestContext,
                     event_queue: EventQueue) -> None:
        pass
