# nanda-chapter

An A2A agent that answers questions about one NANDA chapter. It is deployed on
this runtime like any other agent and reaches a model only through the
runtime's LLM router (`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_MODEL`, all
injected at deploy). It holds no provider key and fetches nothing at run time.

## What it answers from

`src/chapter.json`, written by `snapshot_chapter.py` from the chapter's
`/.well-known/nanda-chapter-join.json`. The script verifies the join document
before taking anything from it (spec/0.7 §4.13): Ed25519 over the JCS bytes of
`payload` by the key `signed_by` encodes, `payload.did == signed_by`,
`payload.public_url` equal to the URL fetched, and the promise never to ask for
secrets. A document that fails any check is refused and nothing is written. The
signed document is kept verbatim in the snapshot, and the tests re-verify it.

```bash
python3 snapshot_chapter.py https://bayarea-agent-production.up.railway.app
```

## Requests

* plain text: a question, answered in plain text;
* `{"question": str, "request_id": str}`: answered with
  `{"request_id", "answer"}` as the one artifact. A request_id gets the answer
  it first got; reusing it for another question is a rejected task.

This is the shape nandatown's `a2a-answer@0.1` Path profile tests.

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
