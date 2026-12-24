# Changelog

## [Unreleased]

## [v0.1.10] - 2026-12-24

### Fixed

- A stdio batch that reuses the ID of a batched call still awaiting its reply now gets a `-32600` error instead of ending the session. Servers that wrap the stdio transport in their own type can apply the same check with `RejectReusedBatchIDs` (#89).

## [v0.1.9] - 2026-12-03

### Fixed

- Legacy `initialize` spans and operation-duration metrics retain the request's protocol version before session negotiation completes (#85).

## [v0.1.8] - 2026-12-02

### Added

- Servers can configure cache hints for cacheable results with `WithSetCacheable` without replacing the instrumented upstream server (#78).
- Server and client instrumentation emits OpenTelemetry MCP semantic-convention spans and operation-duration histograms alongside default-on legacy telemetry, without session telemetry for stateless 2026-07-28 traffic (#77).
- Streamable HTTP spans record JSON-RPC request IDs, with tool-call spans using the request ID for `gen_ai.tool.call.id` and `mcp.tool.call.id` (#76).

### Changed

- Updated `github.com/modelcontextprotocol/go-sdk` to v1.9.0 across the library and examples, preserving `json.Number` structured tool results (#76).

### Fixed

- Invalid-parameter failures are classified as user errors while uncoded and internal handler failures remain system errors (#76).
- Stateless 2026-07-28 requests, including `server/discover`, no longer create active sessions or retain per-request session state (#76).

## [v0.1.7] - 2026-11-27

### Added

- Streamable HTTP tool-call spans now record forwarded caller identity as `user_agent.original`, `mcp.source`, `user.id`, and `token.kind`, with User-Agent as a fallback for missing MCP client names (#68).
- Tools can report an `isError` result as `mcp.error.type=system_error` with `SystemErrorResult` or `_meta["last9/error-type"] = "system_error"`; untagged `isError` results stay `user_error` (#59).

### Fixed

- Tool-call cancellation and deadline errors now record distinct `cancelled` and `deadline_exceeded` outcomes across traces and metrics instead of `system_error` (#64).
- Tool calls preserve validated request trace parents and record `mcp.turn.id` from trace context or explicit turn metadata instead of grouping unrelated calls under a synthetic session query span (#58).
