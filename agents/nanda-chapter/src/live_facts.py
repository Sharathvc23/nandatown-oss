"""The facts the agent answers from, kept current from the chapter's own signed document.

The image carries a verified copy of the chapter's join document (``chapter.json``). That copy
is where the agent starts, and it pins the chapter's identity: its ``did``. While the agent
runs, it fetches the same document again every ``interval`` seconds and replaces its facts only
when the new document

* verifies exactly as the copy did (``join_document.verify_join``), and
* is signed by the same chapter did as the copy.

A fetch that fails, a document that does not verify, or one signed by another key changes
nothing: the agent keeps the last facts it verified and records why the refresh failed. Every
answer reports which copy it came from (``live`` or ``deploy_snapshot``), when that copy was
verified, and the last refresh error, so a reader never has to guess how current an answer is.

The fetch goes only to the URL the copy was fetched from: https, no redirects, at most
256 KiB, 10 s.
"""

from __future__ import annotations

import asyncio
import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from join_document import JOIN_PATH, facts_from, facts_sha256, verify_join

logger = logging.getLogger(__name__)

REFRESH_SECONDS = 600
MAX_BYTES = 262_144
TIMEOUT_SECONDS = 10

# (url) -> the response body; replaced in tests
Fetch = Callable[[str], bytes]


@dataclass(frozen=True)
class Facts:
    facts: dict
    sha256: str
    source: str          # "live" or "deploy_snapshot"
    verified_at: str     # when this copy's signature was checked


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise urllib.error.HTTPError(req.full_url, code,
                                     f"redirect to {newurl} refused", headers, fp)


def fetch_https(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("only https is fetched")
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, headers={"Accept": "application/json",
                                                   "User-Agent": "nanda-chapter-agent"})
    with opener.open(request, timeout=TIMEOUT_SECONDS) as resp:
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError(f"join document larger than {MAX_BYTES} bytes")
    return body


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class LiveFacts:
    def __init__(self, snapshot: dict, fetch: Fetch = fetch_https,
                 interval: float = REFRESH_SECONDS, clock: Callable[[], str] = _now):
        facts = snapshot["facts"]
        source = str(snapshot.get("source", ""))
        if not source.endswith(JOIN_PATH):
            raise ValueError(f"chapter.json source is not a join document URL: {source!r}")
        self.base = source[: -len(JOIN_PATH)]
        self.pinned_did = facts.get("chapter_did")
        if not self.pinned_did:
            raise ValueError("chapter.json names no chapter did to pin")
        self.current = Facts(facts, snapshot.get("sha256") or facts_sha256(facts),
                             "deploy_snapshot", str(snapshot.get("fetched_at", "")))
        self.last_attempt: str | None = None
        self.last_error: str | None = None
        self._fetch = fetch
        self._interval = interval
        self._clock = clock

    def provenance(self) -> dict:
        return {"source": self.current.source, "verified_at": self.current.verified_at,
                "fetched_from": self.base + JOIN_PATH,
                "last_refresh_at": self.last_attempt,
                "last_refresh_error": self.last_error}

    def refresh_once(self) -> bool:
        """Fetch, verify and adopt the chapter's current document. False keeps what we had."""
        self.last_attempt = self._clock()
        try:
            doc = json.loads(self._fetch(self.base + JOIN_PATH))
            payload = verify_join(doc, self.base)
            if payload.get("did") != self.pinned_did:
                raise ValueError(f"signed by {payload.get('did')}, not the pinned chapter"
                                 f" {self.pinned_did}")
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"[:300]
            logger.warning("join document refresh refused: %s", self.last_error)
            return False
        facts = facts_from(payload)
        self.current = Facts(facts, facts_sha256(facts), "live", self.last_attempt)
        self.last_error = None
        return True

    async def run(self) -> None:
        """Refresh now, then every ``interval`` seconds, until cancelled."""
        while True:
            await asyncio.to_thread(self.refresh_once)
            await asyncio.sleep(self._interval)


def chapter_of(facts: dict) -> dict:
    return {"name": facts.get("chapter_name"), "did": facts.get("chapter_did"),
            "url": facts.get("chapter_url")}


def trace_id_of(trace: dict[str, str]) -> str | None:
    """The runtime flow's trace id, from the W3C ``traceparent`` the call arrived with."""
    parts = (trace.get("traceparent") or "").split("-")
    if len(parts) == 4 and len(parts[1]) == 32 and parts[1] != "0" * 32 \
            and all(c in "0123456789abcdef" for c in parts[1]):
        return parts[1]
    return None


def answer_record(answer: str, used: Facts, live: LiveFacts, trace: dict[str, str]) -> dict:
    """One answer with what it came from: the chapter, the facts' hash and copy, and the trace."""
    return {"answer": answer, "chapter": chapter_of(used.facts), "facts_sha256": used.sha256,
            "facts": {**live.provenance(), "source": used.source,
                      "verified_at": used.verified_at},
            "trace_id": trace_id_of(trace)}


def install_refresh(app, live: LiveFacts) -> None:
    """Run ``live.run()`` for as long as the application serves (its lifespan)."""
    import contextlib

    inner = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def lifespan(application):
        task = asyncio.create_task(live.run())
        try:
            async with inner(application) as state:
                yield state
        finally:
            task.cancel()

    app.router.lifespan_context = lifespan
