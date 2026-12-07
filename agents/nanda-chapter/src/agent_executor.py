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

    async def ask(system: str, question: str) -> str:
        resp = await client.chat.completions.create(
            model=model, max_tokens=400,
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
            reply = await self._answerer.reply(context.get_user_input())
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
