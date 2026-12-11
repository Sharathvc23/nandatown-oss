# MCP through the agent proxy

The direct agent proxy and memory forwarding hop preserve `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`. MCP 2026-07-28 uses these headers alongside request metadata. Dropping them causes current clients to fail or negotiate an older protocol.

These are caller-supplied routing hints. The destination MCP SDK must validate their agreement with the body; forwarding them grants no authority. The proxy still removes caller `Authorization`, cookies, proxy credentials, session IDs and supplied identity headers. Nasiko continues to derive its forwarded user identity from authenticated claims. This change does not add stateful legacy MCP session forwarding.

`cargo test --locked -p nasiko-agent-proxy --lib` checks the routing/credential boundary. Test Towns separately qualifies the current MCP SDK through both deployed runtimes, using a signed invocation that the destination service verifies independently of forwarded identity headers.

Protocol contract: [MCP 2026-07-28 Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).
