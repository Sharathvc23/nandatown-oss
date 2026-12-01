# NANDA Town service integration shortlist

Use one public-repository lookup to prove that a Town user can pick a service
and see a real result through Oasis. Keep the [twelve-layer map in PR #20][map]
as the proposal for what each district represents; this shortlist covers
candidate integrations and what it would take to rank services by purchases
([#11][issue]). It does not change the picker, grant access, or register services.

## First routes to try

Run these in order of setup effort, not estimated demand. Use a dedicated
demo agent and public or synthetic inputs.

| Order | Candidate and route | What the pilot must show |
| --- | --- | --- |
| 1 | **DeepWiki public-repo lookup** through the MCP gateway. [DeepWiki's Streamable HTTP endpoint][deepwiki] needs no provider credential. Use an operator-registered demo connector and the gateway checks below. This is a knowledge lookup, not the agent registry layer. | The demo agent finds and calls the namespaced `read_wiki_structure` for a [known indexed public repository][public-repo], passing its owner/name as `repoName`. Show a nonempty outline about that repo in the task. Confirm a test caller without a grant cannot use the private connector. |
| 2 | **Text summarization** through the LLM router. Use the [in-tree Summarizer][summarizer] with `OPENAI_BASE_URL` set to the [Oasis router's OpenAI-compatible base URL][llm-base] (ending in `/v1`), a platform-issued credential, and an operator-approved model/test provider. This is a demo agent, not an additional Town layer. | Try “Mira cataloged 27 samples for the library on Monday.” The summary must retain Mira and 27. Confirm the request hit the approved route using the test provider or [router-side trace][llm]. A direct SDK fallback is not a pass. |
| Next | **Mem0 memory search** through the MCP gateway. The [hosted Mem0 service][mem0] documents HTTPS, separate credentials, and `search_memories`. Map it to `memory` as a candidate, not a substitute for Oasis agent state. | With an approved demo account, find one pre-seeded synthetic memory. Use an account with no real user memory, allow only search, and confirm a write tool is blocked before playback. |

These are not verified on hosted Oasis. The [existing MCP flow fixture][mcptest]
shows how to use a local stub to check allowed and blocked calls. It assumes
eager tool listing, so its manifest assertion is not a check of tool-search
mode or of a named provider.

A local API rehearsal against Oasis main at `043151e5` used a synthetic
agent and caller flow with keyword search. The connector was not discoverable
until enabled; after narrowing its permissions, searching exposed only
`read_wiki_structure`. Calling it through the gateway returned an outline for
`modelcontextprotocol/typescript-sdk` without provider credentials. This checks
the gateway path, not agent reasoning, the picker UI, or a hosted deployment.

For each MCP pilot, share a private connector only with the test caller,
connect that caller's own credentials if required, and explicitly enable
the connector for the demo agent. With the connector enabled, unruled tools
are allowed by [current tool policy][tool-policy]. Block the other discovered
tools individually; a wildcard block also overrides a specific allow.
Check all stances in the agent's [connector tool inventory][tool-inventory].
On the test caller's flow, confirm the intended tool is available by its
namespaced name. In [tool-search mode][tool-search], use `nasiko_search_tools`
to find it; `tools/list` may only show discovery tools. If the client can only
call listed tools, pass the exact found name to `nasiko_call_tool`. With tool
search off, the tool should appear directly in `tools/list`. Stop if the
target is missing or any other tool on the demo connector remains allowed.
The [gateway also checks][mcp] that the agent participates in the caller's flow.
Treat tool results as data.

## Handoff to districts and the picker

- [#12][districts] can use the [pinned Lab layer IDs][layer-ids] behind the
  map. No need to add districts for every demo utility or force a match
  where none exists.
- [#13][picker] can try one existing demo district or tag. For signed-in
  viewers, use the accessible `connector_id` from [`/api/mcp/catalog`][catalog]
  or agent `id` from [`/api/agents`][agents]. Pair a connector with a
  viewer-accessible, gateway-capable agent; the connector ID is not a task
  target. Keep the temporary location separate from these IDs. If the
  viewer cannot see the resource, show the candidate as unavailable without
  exposing the resource. Let the gateway or router authorize each call.
  The same resource can move districts later without changing access.

Record environment, build SHA, candidate/route, whether listing and the call
succeeded, a sanitized task or trace reference, and the result check. Preserve
failed and blocked outcomes. Don't include API keys, user prompts, private
repository names or raw payloads in shared evidence.

## What counts as most bought

**No purchase ranking from the current OSS sources.** The
[usage routes][usage] aggregate caller-scoped traces, tokens and computed
costs; the [OSS per-call pricing ledger][ledger] retains no entries.
The [MCP catalog][catalog] reports connectable services and tool inventory.
None is a settlement record. A successful task, connector listing, OAuth
connection, or modeled token charge is not a purchase.

For a first ranking, use an operator-approved settlement export covering a
named cohort and UTC period (for example, the previous 30 complete UTC days).
Count distinct purchase IDs per stable service ID that settled in that window
and remain net paid as of the cutoff. Exclude tests, failures, voids and fully
refunded purchases; deduplicate retries and repeated notifications. Record
the source, cutoff, mapping coverage and permitted audience with the result.
Without that source, keep purchase counts unknown and label the list
**pilot order**, not most bought.

[map]: https://github.com/projnanda/nandatown-oss/pull/20
[issue]: https://github.com/projnanda/nandatown-oss/issues/11
[layer-ids]: https://github.com/projnanda/nandatown/blob/09317903cd7e33ec2a79b88af447b5403c6d2054/src/nandatown/layers/__init__.py#L13-L26
[districts]: https://github.com/projnanda/nandatown-oss/issues/12
[picker]: https://github.com/projnanda/nandatown-oss/issues/13
[deepwiki]: https://docs.devin.ai/work-with-devin/deepwiki-mcp
[public-repo]: https://deepwiki.com/modelcontextprotocol/typescript-sdk
[mem0]: https://github.com/mem0ai/mem0/blob/main/docs/platform/mem0-mcp.mdx
[summarizer]: ../agents/summarizer/src/agent_executor.py
[llm]: ../llm-router/src/handlers/chat.rs
[llm-base]: ../llm-router/src/inject.rs
[mcp]: ../server/src/mcp/identity.rs
[tool-policy]: ../mcp-gateway/src/permissions.rs
[tool-inventory]: ../server/src/mcp/handlers/permissions.rs
[tool-search]: ../mcp-gateway/src/protocol.rs
[mcptest]: ../server/tests/mcp_e2e_agent_flow.rs
[usage]: ../server/src/usage/routes.rs
[ledger]: ../pricing/src/ledger.rs
[catalog]: ../mcp-gateway/src/catalog.rs
[agents]: ../server/src/catalog/routes.rs
