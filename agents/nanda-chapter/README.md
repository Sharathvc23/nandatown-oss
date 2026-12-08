# nanda-chapter

An A2A agent that answers questions about one NANDA chapter. It is deployed on
this runtime like any other agent and reaches a model only through the
runtime's LLM router (`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_MODEL`, all
injected at deploy). It holds no provider key. The one thing it fetches at run
time is the chapter's own signed join document.

## What it answers from

The chapter's `/.well-known/nanda-chapter-join.json`, verified before anything
is taken from it (spec/0.7 §4.13): Ed25519 over the JCS bytes of `payload` by
the key `signed_by` encodes, `payload.did == signed_by`, `payload.public_url`
equal to the URL fetched, and the promise never to ask for secrets.

* **The deploy copy.** `src/chapter.json`, written by `snapshot_chapter.py`, is
  what the agent starts from, and it pins the chapter's `did`. The signed
  document is kept verbatim in it and the tests re-verify it.
* **The live copy.** `src/live_facts.py` re-fetches the document at start and
  every 10 minutes (https only, no redirects, 256 KB, 10 s). A document is
  adopted only if it verifies **and** names the pinned `did`. Anything else
  (unreachable, tampered, another chapter's key) keeps the copy in use and
  records why in `last_refresh_error`. It never silently falls back to nothing.

```bash
python3 snapshot_chapter.py https://bayarea-agent-production.up.railway.app
```

## Requests

* plain text over A2A: a question, answered in plain text;
* `{"question": str, "request_id": str}` over A2A: answered with
  `{"request_id", "answer"}` as the one artifact. A request_id gets the answer
  it first got; reusing it for another question is a rejected task. This is the
  shape nandatown's `a2a-answer@0.1` Path profile tests;
* `POST /api/v1/ask` with exactly `{"question": str}` (the JSON door the signed
  agent package calls), and the `ask` tool of its MCP server at `/mcp`. Both
  return the same record:

  ```json
  {"answer": "...",
   "chapter": {"name": "...", "did": "did:key:...", "url": "https://..."},
   "facts_sha256": "<sha256 of the JCS facts this answer used>",
   "facts": {"source": "live" | "deploy_snapshot", "verified_at": "...",
             "fetched_from": "...", "last_refresh_at": "...", "last_refresh_error": null},
   "trace_id": "<the runtime flow's trace id, or null>"}
  ```

  `facts` says which copy the answer was given from, so an answer from the
  deploy copy is labelled as one. `trace_id` opens the call in the runtime's
  trace view (`/api/observability/trace/<id>`) for the user the call was made
  as; it is nobody else's to open.

On the hosted runtime the agent is set `parking_policy: resident`, so it is not
parked when idle and a first question does not pay a cold start.

## Build and deploy

```bash
nasiko deploy agents/nanda-chapter
```

Where the build host's containers cannot reach PyPI, put wheels in `wheels/`
first and the image installs offline from them:

```bash
pip download -d agents/nanda-chapter/wheels -r agents/nanda-chapter/requirements.txt \
  --only-binary=:all: --python-version 3.13 --platform manylinux2014_x86_64
```

## Tests

```bash
python -m pytest agents/nanda-chapter/tests -q
```

The model is injected; the A2A tests run the real app over ASGI.
