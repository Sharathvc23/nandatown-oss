"""NANDA chapter agent, deployed on the runtime like any other A2A agent."""

import json
import logging
import os
from pathlib import Path

import click
import uvicorn
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill
from starlette.applications import Starlette

from agent_executor import ChapterExecutor, router_model
from chapter_answer import ChapterAnswerer
from json_ask import ask_route
from nasiko_state import install_shutdown_hooks, make_task_store

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

FACTS = Path(__file__).with_name("chapter.json")


def load_facts(path: Path = FACTS) -> dict:
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(snapshot.get("facts"), dict):
        raise SystemExit(f"{path}: no facts object; run"
                         " snapshot_chapter.py")
    return snapshot


def build_card(snapshot: dict, url: str) -> AgentCard:
    facts = snapshot["facts"]
    name = facts.get("chapter_name") or "NANDA chapter"
    return AgentCard(
        name=f"{name} agent",
        description=(f"Answers questions about {name} from the chapter's"
                     " own signed, public documents."),
        supported_interfaces=[AgentInterface(protocol_binding="JSONRPC",
                                             url=url)],
        version=snapshot.get("agent_version", "0.1.0"),
        default_input_modes=["text/plain", "application/json"],
        default_output_modes=["text/plain", "application/json"],
        capabilities=AgentCapabilities(streaming=False),
        skills=[AgentSkill(
            id="answer",
            name="Answer questions about the chapter",
            description=("Plain text in, plain text out; or"
                         ' {"question","request_id"} in and'
                         ' {"request_id","answer"} out, where a request_id'
                         " always gets the answer it first got."),
            tags=["nanda", "chapter", "answer"],
            examples=["How does an agent join this chapter?"],
        )],
    )


def build_app(answerer: ChapterAnswerer, card: AgentCard,
              source: dict | None = None) -> Starlette:
    handler = DefaultRequestHandler(agent_executor=ChapterExecutor(answerer),
                                    task_store=make_task_store(),
                                    agent_card=card)
    routes = (create_agent_card_routes(card)
              # Both dialects on one door: A2A 1.x SendMessage, and 0.3 message/send,
              # which nandatown's Path client and older peers speak.
              + create_jsonrpc_routes(handler, rpc_url="/",
                                      enable_v0_3_compat=True))
    if source is not None:
        routes = routes + [ask_route(answerer, source)]
    app = Starlette(routes=routes)
    install_shutdown_hooks(app)
    return app


@click.command()
@click.option("--host", default="0.0.0.0")
@click.option("--port", default=int(os.environ.get("PORT", "8000")), type=int)
def main(host: str, port: int) -> None:
    snapshot = load_facts()
    url = os.getenv("HOST_OVERRIDE", f"http://{host}:{port}/")
    answerer = ChapterAnswerer(snapshot["facts"], router_model())
    logger.info("chapter agent for %s, facts sha256 %s",
                snapshot["facts"].get("chapter_name"), snapshot.get("sha256"))
    uvicorn.run(build_app(answerer, build_card(snapshot, url), snapshot),
                host=host, port=port)


if __name__ == "__main__":
    main()
