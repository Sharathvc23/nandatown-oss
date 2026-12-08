# NANDA chapter agent on this runtime: runbook and proof chain

The goal is one stack, shown working end to end, on our forks only:

```
webagentica agent.pkg (signed with the chapter key)
  -> remote tool -> this runtime's ingress (/api/agents/{id}/)
     -> agents/nanda-chapter (answers from the chapter's signed join document)
        -> this runtime's LLM router -> Anthropic
nandatown Path (a2a-answer@0.1, --bearer-env) tests that agent through the same ingress
nandatown Lab scenarios with our layers, each with its failing control
```

## Branches

| Repo | Branch | What |
|---|---|---|
| Sharathvc23/nandatown-oss | `nanda/chapter-agent` | `agents/nanda-chapter`, `NASIKO_EXTRA_CA_FILE` for the router |
| Sharathvc23/nandatown | `integration/chapters` | did:key, observers, path-card fix, v3 resolver, `a2a-answer@0.1`, `--bearer-env` |
| Sharathvc23/webagentica | not yet forked | chapter `agent.pkg` |

## Done and checked

* `agents/nanda-chapter`: 18 tests pass (`python -m pytest agents/nanda-chapter/tests -q`).
  The checked-in `src/chapter.json` is bayarea's join document, verified at snapshot time and
  re-verified by the tests.
* Deployed with `nasiko deploy`. Through the ingress, the card is `401` without a token and
  `200` with one.
* nandatown `integration/chapters`: 14 `a2a-answer` tests pass. Of the full suite, 2018 pass;
  the 2 failures (`test_url_credentials` read-only home) also fail on main when run as root.
* llm-router unit tests: 976 pass with the extra-roots change.

* Lab, nandatown `integration/chapters`, 2026-12-07. Each layer passes and its control fails,
  and every bundle re-verifies (`nandatown verify`: hashes match, the evaluator reproduces the
  recorded result):

  | Scenario | Verdict | Control | Verdict |
  |---|---|---|---|
  | `verifier_cannot_forge` | PASSED | `verifier_cannot_forge_hmac` | FAILED |
  | `lone_observer` | PASSED | `lone_observer_single` | FAILED |
  | `registry_operator_rewrite` | PASSED | `registry_operator_rewrite_owned` | FAILED |

* **Path through the runtime's ingress, 2026-12-08.** `a2a-answer@0.1`, `--bearer-env`, the model
  reached only through the runtime's router (Anthropic). Every bundle re-verifies, and none
  contains the bearer token:

  | Run | Verdict | Stages |
  |---|---|---|
  | card digest pinned (`sha256:e1c138c2…`) | PASSED | 6 of 6 |
  | control: wrong pin | FAILED at `descriptor_consistency` | 2 of 6 |
  | unpinned | PASSED | 5 of 6, descriptor not tested |

  Path checks the answer's shape, not its truth. Read by hand, the answer to "how does an agent
  join, and how does it sign requests?" matches the signed facts: register is
  `POST /api/members (auth: none)`, admission is closed, and the canonical string is quoted whole.

## Not done

1. webagentica: fork, chapter `agent.pkg`, run in `agentpkg` and the Chrome runtime. Remote tools
   need public HTTPS on 443, so the live leg needs this runtime on a public Docker host.
2. Turn off Town 2 observer, concierge and Path test-on-join on the five chapters.

## Bring-up in a cloud session (proxy-terminated TLS)

Container builds cannot trust the egress proxy, so the server is built natively and agent
images install from vendored wheels.

```bash
# Docker: pulls through a mirror (Docker Hub rate-limits)
echo '{"registry-mirrors":["https://mirror.gcr.io"]}' | sudo tee /etc/docker/daemon.json
nohup dockerd >/tmp/dockerd.log 2>&1 &
docker compose -f docker-compose.infra.yml up -d

# Server: protoc, and swagger-ui from npm because GitHub release downloads are blocked
sudo apt-get update && sudo apt-get install -y protobuf-compiler
npm pack swagger-ui-dist@5.17.14   # repack as swagger-ui-5.17.14/dist/ in a zip
SWAGGER_UI_DOWNLOAD_URL=file:///path/swagger-ui-v5.17.14.zip cargo build -p nasiko-server -p nasiko

# server/.env from server/.env.example, plus:
#   LLM_GATEWAY_BASE_URL=http://172.17.0.1:8080
#   NASIKO_EXTRA_CA_FILE=/root/.ccr/ca-bundle.crt
#   DEFAULT_PROVIDER=anthropic
#   DEFAULT_MODEL=<a Claude model id>
#   PLATFORM_ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY   (exported at launch, never written to a file)
# An inherited ANTHROPIC_BASE_URL (the SDK convention, no /v1) is normalized to .../v1.
cd server && set -a && . ./.env && set +a \
  && PLATFORM_ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY" ../target/debug/nasiko-server

nasiko connect http://localhost:8080 --name local --login=false
nasiko auth login --password            # needs a TTY

pip download -d agents/nanda-chapter/wheels -r agents/nanda-chapter/requirements.txt \
  --only-binary=:all: --python-version 3.13 --platform manylinux2014_x86_64
nasiko deploy agents/nanda-chapter --name nanda-chapter -y
```

## What the runtime does to a request, measured

* **The card's interface URL is the agent's mount.** The runtime stores the path of the card's
  `url` as the agent's A2A mount and forwards `POST /api/agents/{id}/` to it. Advertising the
  ingress URL (via `HOST_OVERRIDE`) made the mount `/api/agents/{id}` and every POST a 404. The
  card advertises the container root; callers use the ingress URL. Path records the card's
  cross-origin interface as `not_followed` and invokes the URL it was given, which is correct.
* **The ingress adds parts.** After the caller's text part it appends the current time and any
  org policy as separate parts, and may fold earlier turns into the first part ahead of
  `\n\nCurrent message: `. The agent reads the first text part after that marker; joining every
  part (`get_user_input()`) broke structured requests.
* **Every model call must carry the flow's `traceparent`.** The router refuses one without it
  (`403 traceparent missing`). The agent copies the inbound `traceparent`/`tracestate` onto its
  model call.

* **The router appends a brevity directive to every model call** unless the agent opts out of
  compression. It truncated the canonical signing string mid-quote. This agent quotes protocol
  strings exactly, so it is opted out after deploy:
  `curl -X PUT -H "Authorization: Bearer $TOKEN" -d '{"compress_enabled": false}' .../api/agents/<id>`.
* **Path speaks A2A 0.3 (`message/send`); a2a-sdk 1.x serves `SendMessage`.** The agent enables
  the SDK's 0.3 compatibility so both dialects reach the same handler.
* **`ANTHROPIC_BASE_URL` was taken to include `/v1`.** The Anthropic SDKs set it to the bare
  origin, so every call went to `/messages` and got an empty 404. The router now adds `/v1` to a
  bare origin, as it already did for the OpenAI base.

Through the ingress, before a provider key: a malformed structured request is
`TASK_STATE_REJECTED` by the agent with no model call; a question reaches the router, passes the
trace check, and stops at `No API key for provider`.

## Path through the ingress

```bash
export NASIKO_TOKEN=<the CLI session token from ~/.nasiko/config.json>
nandatown test-agent --url http://localhost:8080/api/agents/<id>/ \
  --path-profile a2a-answer@0.1 --bearer-env NASIKO_TOKEN
```

The token is withheld from the bundle; a subject that echoes it back gets `[bearer withheld]`.
