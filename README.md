# mcp-go-sdk

MCP servers are black boxes. You ship one, an LLM starts calling it, and you have no idea what's happening inside — which tools fire, how long they take, what fails, why. That's not acceptable in production.

This library fixes it. Wrap your server or client with two lines and get full OpenTelemetry observability: traces, metrics, structured logs — all correlated, all standard.

```go
server, err := mcp.NewServer("my-server", "1.0.0")
client, err := mcp.NewClient("my-agent", "1.0.0")
```

Set `OTEL_EXPORTER_OTLP_ENDPOINT` and you're done. No configuration files, no boilerplate, no instrumentation scattered across your handlers.

## Installation

```bash
go get github.com/last9/mcp-go-sdk
```

## The thirty-second version

```go
package main

import (
    "context"
    "log"

    sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
    mcp "github.com/last9/mcp-go-sdk/mcp"
)

type SearchArgs struct {
    Query string `json:"query"`
    Limit int    `json:"limit,omitempty"`
}

func main() {
    server, err := mcp.NewServer("search-server", "1.0.0")
    if err != nil {
        log.Fatal(err)
    }
    defer server.Shutdown(context.Background())

    tool := &sdkmcp.Tool{
        Name:        "search",
        Description: "Search the knowledge base",
    }

    mcp.RegisterInstrumentedTool(server, tool, func(ctx context.Context, req *sdkmcp.CallToolRequest, args SearchArgs) (*sdkmcp.CallToolResult, any, error) {
        // your logic here — untouched, unmodified
        return &sdkmcp.CallToolResult{
            Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "results..."}},
        }, nil, nil
    })

    if err := server.Serve(context.Background(), &sdkmcp.StdioTransport{}); err != nil {
        log.Fatal(err)
    }
}
```

Your business logic stays exactly as it was. The instrumentation happens around it, not inside it.

## What you actually get

Every MCP method produces a span named `{mcp.method.name} {target}` when a tool or prompt target exists, and `{mcp.method.name}` otherwise — for example, `tools/call search` and `resources/read` — with attributes pinned to OpenTelemetry semantic-conventions-genai v1.41.0:

```
gen_ai.system            = mcp
gen_ai.operation.name    = execute_tool
gen_ai.tool.name         = search
mcp.method.name          = tools/call
mcp.protocol.version     = 2026-07-28
mcp.tool.name            = search
mcp.server.transport     = streamable
mcp.client.name          = claude-desktop
mcp.source               = chatgpt
user.id                  = user-123
token.kind               = oauth
user_agent.original      = last9-mcp-server/1.2.3
mcp.operation.status     = success | error | cancelled | deadline_exceeded
```

These aren't made-up attribute names. They're the emerging standard for AI observability, which means your traces compose with whatever else you're already shipping to your backend.

For Streamable HTTP tool calls, the SDK records non-empty `User-Agent`,
`X-Last9-Source`, `X-Last9-User`, and `X-Last9-Token-Kind` headers as the
attributes shown above. `User-Agent` also supplies `mcp.client.name` when MCP
client info has no name; an explicit MCP client name always takes precedence.
The SDK never records a user email header.

### Query correlation

When Claude calls three tools in a single reasoning turn, those are three separate RPC calls arriving at your server. Without correlation, you get three unrelated traces. That's useless.

Tool calls preserve the remote parent from a valid W3C `traceparent` HTTP header, falling back to `_meta.traceparent` (with optional `_meta.tracestate`). Their `mcp.turn.id` is the validated trace ID. Without trace context, `_meta["last9/turn-id"]` or `_meta["x-codex-turn-metadata"].turn_id` supplies a correlation attribute; it does not create a shared parent or trace. Calls without either remain independent. Clients must send turn context on each call; session identity and `tools/list` do not define turn boundaries.

### Error classification

A failed `tools/call` records `mcp.operation.status` and `mcp.error.type` on its span, its `error.occurred` event, `mcp.tool.calls.total`, and `mcp.tool.errors.total`. Errors matching `context.Canceled` record `cancelled` for both attributes; errors matching `context.DeadlineExceeded` record `deadline_exceeded`, including wrapped errors. Other Go errors that reach the middleware (a protocol or raw-handler failure) remain `mcp.operation.status=error` and `mcp.error.type=system_error`. An `isError` result remains an `error` with legacy type `user_error` (the tool ran and rejected the call) unless the handler tags it as a server-side failure. The standard operation-duration metric and span instead use `error.type=tool_error` for any `isError` result, as required by the pinned semantic conventions.

Typed handlers registered with `RegisterInstrumentedTool` (or `sdkmcp.AddTool`) are the common case here: the go-sdk converts their returned Go `error` into an untagged `isError` result before the middleware sees it, so `return nil, nil, err` records `user_error`. Return `SystemErrorResult` for server-side failures instead:

```go
resp, err := client.Do(httpReq)
if err != nil {
    // Upstream failed: the model still sees the message, dashboards see system_error.
    return mcp.SystemErrorResult("search backend unavailable: " + err.Error()), nil, nil
}
```

`SystemErrorResult` sets `_meta["last9/error-type"] = "system_error"` (`mcp.MetaKeyErrorType`); set that key yourself on any `isError` result to the same effect. Clients instrumented with this SDK read the same tag.

### Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `mcp.server.operation.duration` | Histogram (seconds) | Every method as observed by the receiver |
| `mcp.client.operation.duration` | Histogram (seconds) | Every method as observed by the sender |
| `mcp.tool.calls.total` | Counter | Tool invocations |
| `mcp.tool.call.duration.seconds` | Histogram | Tool latency |
| `mcp.tool.errors.total` | Counter | Tool failures |
| `mcp.resource.reads.total` | Counter | Resource reads |
| `mcp.resource.read.duration.seconds` | Histogram | Resource read latency |
| `mcp.prompt.gets.total` | Counter | Prompt fetches |
| `mcp.prompt.get.duration.seconds` | Histogram | Prompt fetch latency |
| `mcp.sampling.creates.total` | Counter | Sampling calls |
| `mcp.sampling.create.duration.seconds` | Histogram | Sampling latency |
| `mcp.server.request.duration.seconds` | Histogram | All operations |
| `mcp.active.sessions` | Gauge | Clients connected through the `initialize` handshake right now. Drops when the client disconnects, the idle session expires, or the server shuts down. |

Flushed every 10 seconds. Histogram buckets are set to sensible defaults for LLM workloads — not the generic OTel defaults that make P99 charts useless.

The standard histograms use explicit semantic-convention buckets and always
carry `mcp.method.name`. Tool and prompt operations add `gen_ai.tool.name` or
`gen_ai.prompt.name` (omitted under `WithDisablePromptCapture`); failures add
`error.type`, and JSON-RPC error responses also add `rpc.response.status_code`.
`mcp.protocol.version` is added when negotiated or provided in 2026-07-28
request metadata. Stateless
2026-07-28 requests do not emit a session identifier or session-duration metric.

Legacy telemetry remains enabled by default for a migration window. Use
`WithDisableLegacyTelemetry` after moving dashboards to the standard series.
The planned next major release will flip that default.

| Legacy | Standard replacement |
|--------|----------------------|
| `mcp.server.request.duration.seconds` | `mcp.server.operation.duration` |
| `mcp.tool.call.duration.seconds` | operation duration + `mcp.method.name=tools/call` |
| `mcp.resource.read.duration.seconds` | operation duration + `mcp.method.name=resources/read` |
| `mcp.prompt.get.duration.seconds` | operation duration + `mcp.method.name=prompts/get` |
| `mcp.sampling.create.duration.seconds` | operation duration + `mcp.method.name=sampling/createMessage` |
| `mcp.tool.calls.total`, `mcp.tool.errors.total`, family counters | derive counts from operation spans or duration points |

### Logs

Every log line emitted through `log/slog` automatically carries `trace_id` and `span_id` pulled from context. When a tool fails, you don't grep through logs trying to figure out which trace it belonged to. You click the span, open the correlated logs, and you're there.

## Environment variables

```bash
# Where to send everything (one endpoint if your collector handles all signals)
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318

# Or per-signal if you need it
OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://localhost:4318/v1/traces
OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://localhost:4318/v1/metrics
OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://localhost:4318/v1/logs

# Who you are
OTEL_SERVICE_NAME=my-mcp-server
OTEL_SERVICE_VERSION=1.0.0
OTEL_RESOURCE_ATTRIBUTES=deployment.environment=production
```

Standard OTel conventions throughout. No proprietary configuration.

## Options

The defaults are good. You shouldn't need most of these. But they're here when you do.

```go
server, err := mcp.NewServerWithOptions("my-server", "1.0.0",
    // Strip arguments and URIs from spans — right call for PII-sensitive deployments
    mcp.WithDisableArgCapture(),
    mcp.WithDisableResourceCapture(),
    mcp.WithDisablePromptCapture(),
    mcp.WithDisableSamplingCapture(),

    // Skip entire operation families you don't use: no spans or metrics,
    // requests still reach your handlers
    mcp.WithDisableResources(),
    mcp.WithDisablePrompts(),
    mcp.WithDisableSampling(),

    // Stop emitting the default-on pre-semconv metric names
    mcp.WithDisableLegacyTelemetry(),

    // Your app already initialized OTel — don't let us clobber it
    mcp.WithSkipProviderInit(),

    // How long before we consider a session idle
    mcp.WithSessionTimeout(15 * time.Minute),

    // Set cache hints on cacheable protocol results
    mcp.WithSetCacheable(func(ctx context.Context, req sdkmcp.Request, c *sdkmcp.Cacheable) {
        c.TTLMs = 60_000
        c.CacheScope = "private"
    }),

    // Minimum severity that gets exported to OTel Logs
    mcp.WithLogLevel(slog.LevelWarn),
)
```

`WithSkipProviderInit` deserves a call-out. If your application already calls `otel.SetTracerProvider`, use this option. Without it we register our own global providers and you end up with two pipelines fighting each other. With it, we pick up yours and everything goes through one place.

If one process creates more than one server or client without this option, the first to start registers the global providers. The others still export their own spans, metrics and logs through their own providers; they just don't replace the globals. If the first one shuts down while others are still running, its providers are flushed but kept alive, so anything using the globals keeps exporting, and they are shut down when the last instance stops.

## Outbound HTTP

Your tools probably make HTTP calls. Those calls should be children of the tool span, not invisible gaps in your trace. Pass the context and wrap the client:

```go
func handleSearch(ctx context.Context, req *sdkmcp.CallToolRequest, args SearchArgs) (*sdkmcp.CallToolResult, any, error) {
    client := mcp.WithHTTPTracing(&http.Client{Timeout: 10 * time.Second})

    httpReq, _ := http.NewRequestWithContext(ctx, "GET", "https://api.example.com/search", nil)
    resp, err := client.Do(httpReq)
    // ...
}
```

The full call chain — LLM reasoning turn → tool call → HTTP request — appears as one connected trace. That's what you need to find real latency bottlenecks.

## Client instrumentation

Building an agent or orchestrator that calls MCP servers? Instrument the client the same way:

```go
client, err := mcp.NewClient("my-agent", "1.0.0")
if err != nil {
    log.Fatal(err)
}
defer client.Shutdown(context.Background())

session, err := client.Connect(ctx, &sdkmcp.StdioTransport{}, nil)
if err != nil {
    log.Fatal(err)
}

// Every call through the session is automatically traced
result, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
    Name:      "search",
    Arguments: args,
})
```

Client spans measure total round-trip latency — not just server processing time. Server name and version are populated automatically from the MCP initialize handshake. The same options apply:

```go
client, err := mcp.NewClientWithOptions("my-agent", "1.0.0",
    mcp.WithDisableArgCapture(),
    mcp.WithSkipProviderInit(),
)
```

## If your app already has OTel

Common case for mature services. Hand off your existing providers and we use them:

```go
otel.SetTracerProvider(yourTracerProvider)
otel.SetMeterProvider(yourMeterProvider)

server, err := mcp.NewServerWithOptions("my-server", "1.0.0",
    mcp.WithSkipProviderInit(),
)
```

No duplicate pipelines. No surprise exporter registrations. Your observability stack stays under your control.

## Claude Desktop setup

Point your server binary at a collector by setting env vars in the MCP config (`~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
{
    "mcpServers": {
        "my-server": {
            "command": "/path/to/your/binary",
            "env": {
                "OTEL_EXPORTER_OTLP_ENDPOINT": "http://localhost:4318",
                "OTEL_SERVICE_NAME": "my-mcp-server"
            }
        }
    }
}
```

## Examples

- [stdio server](examples/stdio/) — calculator, data processor, random generator, outbound HTTP
- [HTTP server](examples/http/) — streamable HTTP transport with weather, news, and database tools

## License

MIT
