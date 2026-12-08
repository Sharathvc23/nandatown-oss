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
from live_facts import LiveFacts, install_refresh
from mcp_server import mcp_route
from nasiko_state import install_shutdown_hooks, make_task_store
from telemetry import init_telemetry, instrument_app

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
        capabilities=AgentCapabilities(streaming=True),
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
              live: LiveFacts | None = None, refresh: bool = False) -> Starlette:
    handler = DefaultRequestHandler(agent_executor=ChapterExecutor(answerer),
                                    task_store=make_task_store(),
                                    agent_card=card)
    routes = (create_agent_card_routes(card)
              # Both dialects on one door: A2A 1.x SendMessage, and 0.3 message/send,
              # which nandatown's Path client and older peers speak.
              + create_jsonrpc_routes(handler, rpc_url="/",
                                      enable_v0_3_compat=True))
    if live is not None:
        routes = routes + [ask_route(answerer, live),
                           mcp_route(answerer, live, card.version)]
    app = Starlette(routes=routes)
    instrument_app(app)
    install_shutdown_hooks(app)
    if live is not None and refresh:
        install_refresh(app, live)
    return app


def wildcard_host() -> str:
    """``::`` where the host has IPv6 (it takes IPv4 too on Linux), else ``0.0.0.0``.

    Railway's private network can be IPv6-only, so an agent on ``0.0.0.0`` is unreachable
    there; a Docker network without IPv6 cannot bind ``::`` at all.
    """
    import socket
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::", 0))
        return "::"
    except OSError:
        return "0.0.0.0"


@click.command()
@click.option("--host", default="auto",
              help="Bind address; 'auto' is :: with IPv6, else 0.0.0.0.")
@click.option("--port", default=int(os.environ.get("PORT", "8000")), type=int)
def main(host: str, port: int) -> None:
    # First, so the model client below is created already instrumented.
    logger.info("telemetry: %s", init_telemetry())
    if host == "auto":
        host = wildcard_host()
    snapshot = load_facts()
    # A wildcard bind is not an address: the card names localhost, and the runtime mounts the
    # card's path, not its host.
    card_host = "localhost" if host in ("0.0.0.0", "::") else host
    url = os.getenv("HOST_OVERRIDE", f"http://{card_host}:{port}/")
    live = LiveFacts(snapshot)
    answerer = ChapterAnswerer(lambda: live.current.facts, router_model())
    logger.info("chapter agent for %s, deploy facts sha256 %s, refreshing from %s",
                snapshot["facts"].get("chapter_name"), snapshot.get("sha256"), live.base)
    uvicorn.run(build_app(answerer, build_card(snapshot, url), live, refresh=True),
                host=host, port=port)


if __name__ == "__main__":
    main()
