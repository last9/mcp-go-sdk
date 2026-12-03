package mcp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// Last9MCPClient wraps an upstream MCP client with comprehensive OpenTelemetry
// observability: distributed tracing, metrics, and structured log records that
// are automatically correlated to the active trace span.
//
// Use NewClient or NewClientWithOptions to construct one, then call Connect to
// open a session. All RPC calls made through the returned ClientSession are
// automatically instrumented via the sending middleware registered here.
type Last9MCPClient struct {
	Client     *sdkmcp.Client
	clientName string

	tracer trace.Tracer
	logger *slog.Logger
	inst   *instruments
	cfg    *config

	// Server identity — populated after the first Connect() from InitializeResult.
	mu              sync.RWMutex
	serverName      string
	serverVersion   string
	transport       string
	protocolVersion string

	// Held for Shutdown so we can flush all three OTel pipelines.
	traceProvider  *sdktrace.TracerProvider
	metricProvider *sdkmetric.MeterProvider
	logProvider    *sdklog.LoggerProvider
}

// NewClient creates an instrumented MCP client with default observability
// configuration. OTLP endpoints are read from the standard OTel environment
// variables.
func NewClient(clientName, version string) (*Last9MCPClient, error) {
	return NewClientWithOptions(clientName, version)
}

// NewClientWithOptions creates an instrumented MCP client with the given
// Option values applied on top of the defaults.
func NewClientWithOptions(clientName, version string, opts ...Option) (*Last9MCPClient, error) {
	cfg := defaultConfig()
	for _, o := range opts {
		o(cfg)
	}

	ctx := context.Background()

	var tp *sdktrace.TracerProvider
	var mp *sdkmetric.MeterProvider
	var lp *sdklog.LoggerProvider
	var logger *slog.Logger

	if !cfg.skipOTelInit {
		var err error
		tp, mp, lp, logger, err = initOpenTelemetry(ctx, clientName, version, cfg.applyLogLevel(slog.Default()))
		if err != nil {
			return nil, fmt.Errorf("initializing OpenTelemetry: %w", err)
		}
	} else {
		logger = slog.Default()
	}
	logger = cfg.applyLogLevel(logger)

	tracerProvider, meterProvider := instrumentationProviders(tp, mp)
	tracer := tracerProvider.Tracer(clientName)
	inst, err := initInstruments(meterProvider.Meter(clientName), cfg.legacyTelemetry)
	if err != nil {
		return nil, fmt.Errorf("initializing metric instruments: %w", err)
	}

	info := &sdkmcp.Implementation{Name: clientName, Version: version}
	c := &Last9MCPClient{
		Client:         sdkmcp.NewClient(info, nil),
		clientName:     clientName,
		tracer:         tracer,
		logger:         logger,
		inst:           inst,
		cfg:            cfg,
		traceProvider:  tp,
		metricProvider: mp,
		logProvider:    lp,
	}

	c.Client.AddSendingMiddleware(c.clientMiddleware)

	logger.Info("mcp client initialised",
		"client.name", clientName,
		"client.version", version,
	)
	return c, nil
}

// Connect establishes a session with an MCP server. Server identity is
// populated from the initialize handshake result and used in all subsequent
// span and metric attributes.
func (c *Last9MCPClient) Connect(ctx context.Context, transport sdkmcp.Transport, opts *sdkmcp.ClientSessionOptions) (*sdkmcp.ClientSession, error) {
	transportName := mapClientTransport(transport)

	c.mu.Lock()
	c.transport = transportName
	c.mu.Unlock()

	session, err := c.Client.Connect(ctx, instrumentClientTransport(transport), opts)
	if err != nil {
		c.logger.ErrorContext(ctx, "mcp client connect failed",
			"transport", transportName,
			"err", err,
		)
		return nil, err
	}

	if result := session.InitializeResult(); result != nil {
		c.mu.Lock()
		c.protocolVersion = result.ProtocolVersion
		if result.ServerInfo != nil {
			c.serverName = result.ServerInfo.Name
			c.serverVersion = result.ServerInfo.Version
		}
		c.mu.Unlock()
	}

	c.mu.RLock()
	sName, sVer := c.serverName, c.serverVersion
	c.mu.RUnlock()

	c.logger.InfoContext(ctx, "mcp client connected",
		"client.name", c.clientName,
		"server.name", sName,
		"server.version", sVer,
		"transport", transportName,
	)
	return session, nil
}

// instrumentClientTransport captures the JSON-RPC ID where the SDK assigns it:
// immediately before the request is written. Sending middleware runs earlier,
// while SDK-originated requests still carry a zero ID.
func instrumentClientTransport(transport sdkmcp.Transport) sdkmcp.Transport {
	switch t := transport.(type) {
	case *sdkmcp.StreamableClientTransport:
		clone := *t
		clone.HTTPClient = instrumentHTTPClient(t.HTTPClient)
		return &clone
	case *sdkmcp.SSEClientTransport:
		clone := *t
		clone.HTTPClient = instrumentHTTPClient(t.HTTPClient)
		return &clone
	case *sdkmcp.LoggingTransport:
		clone := *t
		clone.Transport = instrumentClientTransport(t.Transport)
		return &clone
	default:
		return clientIDTransport{Transport: transport}
	}
}

func instrumentHTTPClient(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	clone := *client
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	clone.Transport = clientIDRoundTripper{RoundTripper: transport}
	return &clone
}

type clientIDRoundTripper struct{ http.RoundTripper }

func (rt clientIDRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		closeErr := req.Body.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		if msg, err := jsonrpc.DecodeMessage(body); err == nil {
			setClientRequestID(req.Context(), msg)
		}
	}
	return rt.RoundTripper.RoundTrip(req)
}

type clientIDTransport struct{ sdkmcp.Transport }

func (t clientIDTransport) Connect(ctx context.Context) (sdkmcp.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return clientIDConnection{Connection: conn}, nil
}

type clientIDConnection struct{ sdkmcp.Connection }

func (c clientIDConnection) Write(ctx context.Context, msg jsonrpc.Message) error {
	setClientRequestID(ctx, msg)
	return c.Connection.Write(ctx, msg)
}

func setClientRequestID(ctx context.Context, msg jsonrpc.Message) {
	req, ok := msg.(*jsonrpc.Request)
	if !ok || !req.ID.IsValid() {
		return
	}
	trace.SpanFromContext(ctx).SetAttributes(requestIDAttributesFromID(req.ID, req.Method == opToolsCall)...)
}

// Shutdown flushes and closes all three OTel pipelines (traces, metrics, logs).
func (c *Last9MCPClient) Shutdown(ctx context.Context) error {
	c.logger.InfoContext(ctx, "mcp client shutting down")

	return shutdownProviders(ctx, c.traceProvider, c.metricProvider, c.logProvider)
}

// clientMiddleware is the sending middleware registered on the underlying
// Client. It fires before every outgoing RPC, dispatching to operation-specific
// handlers that create spans and record metrics.
func (c *Last9MCPClient) clientMiddleware(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
	return func(ctx context.Context, method string, req sdkmcp.Request) (result sdkmcp.Result, err error) {
		protocolVersion := c.requestProtocolVersion(req)
		ctx = context.WithValue(ctx, protocolVersionContextKey{}, protocolVersion)
		if c.cfg.instrumented(method) {
			start := time.Now()
			defer func() {
				c.inst.clientOperationDuration.Record(ctx, time.Since(start).Seconds(), metric.WithAttributes(c.cfg.operationDurationAttrs(method, protocolVersion, req, result, err)...))
			}()
		}
		if !c.cfg.instrumented(method) {
			return next(ctx, method, req)
		}

		switch method {
		case opToolsCall:
			return c.handleClientToolCall(ctx, next, req)
		case opResourcesRead:
			return c.handleClientResourceRead(ctx, next, req)
		case opPromptsGet:
			return c.handleClientPromptGet(ctx, next, req)
		}
		return c.handleClientSimpleOp(ctx, next, method, req)
	}
}

func (c *Last9MCPClient) requestProtocolVersion(req sdkmcp.Request) string {
	if version := requestProtocolVersion(req); version != "" {
		return version
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.protocolVersion
}

// connInfo returns the current server name and transport under the read lock.
func (c *Last9MCPClient) connInfo() (serverName, transport string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.serverName, c.transport
}

func (c *Last9MCPClient) handleClientToolCall(ctx context.Context, next sdkmcp.MethodHandler, req sdkmcp.Request) (sdkmcp.Result, error) {
	toolName := ""
	if params, ok := req.GetParams().(*sdkmcp.CallToolParamsRaw); ok {
		toolName = params.Name
	}

	serverName, transport := c.connInfo()

	attrs := []attribute.KeyValue{
		keyGenAISystem.String(genAISystem),
		keyGenAIToolName.String(toolName),
		keyMCPToolName.String(toolName),
		keyMCPServerName.String(serverName),
		keyMCPServerTransport.String(transport),
		keyMCPClientName.String(c.clientName),
	}
	attrs = append(attrs, semanticSpanAttrs(ctx, opToolsCall)...)
	attrs = append(attrs, requestIDAttributes(req, true)...)

	ctx, span := c.tracer.Start(ctx, toolSpanName(toolName), trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(attrs...))
	defer span.End()

	span.AddEvent("tool.invoked", trace.WithAttributes(keyMCPToolName.String(toolName)))

	start := time.Now()
	mAttrs := toolAttrs(toolName, transport, c.clientName)
	result, err := next(ctx, opToolsCall, req)
	span.SetAttributes(c.cfg.operationConditionalAttrs(opToolsCall, req, result, err)...)
	duration := time.Since(start)

	c.inst.toolDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(mAttrs...))
	c.inst.requestDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(mAttrs[:4]...))

	if success, opStatus, errType, errMsg := classifyToolResult(result, err); success {
		callAttrs := append(mAttrs, keyMCPOperationStatus.String(opStatus))
		c.inst.toolCalls.Add(ctx, 1, metric.WithAttributes(callAttrs...))
		span.SetStatus(codes.Ok, "")
		span.SetAttributes(keyMCPOperationStatus.String(opStatus))
		span.AddEvent("result.received", trace.WithAttributes(
			keyMCPOperationStatus.String(opStatus),
		))
	} else {
		outcomeAttrs := []attribute.KeyValue{
			keyMCPOperationStatus.String(opStatus),
			keyMCPErrorType.String(errType),
		}
		c.inst.toolCalls.Add(ctx, 1, metric.WithAttributes(append(mAttrs, outcomeAttrs...)...))
		if err != nil {
			span.RecordError(err)
		}
		span.SetStatus(codes.Error, errMsg)
		span.SetAttributes(
			keyMCPOperationStatus.String(opStatus),
			keyMCPErrorType.String(errType),
			keyMCPErrorMessage.String(errMsg),
			keyErrorType.String(operationErrorType(opToolsCall, result, err)),
		)
		span.AddEvent("error.occurred", trace.WithAttributes(
			keyMCPOperationStatus.String(opStatus),
			keyMCPErrorType.String(errType),
			keyMCPErrorMessage.String(errMsg),
		))
		c.inst.toolErrors.Add(ctx, 1, metric.WithAttributes(
			append(mAttrs, outcomeAttrs...)...,
		))
	}

	return result, err
}

func (c *Last9MCPClient) handleClientResourceRead(ctx context.Context, next sdkmcp.MethodHandler, req sdkmcp.Request) (sdkmcp.Result, error) {
	serverName, transport := c.connInfo()

	attrs := []attribute.KeyValue{
		keyGenAISystem.String(genAISystem),
		keyMCPServerName.String(serverName),
		keyMCPServerTransport.String(transport),
		keyMCPClientName.String(c.clientName),
	}
	attrs = append(attrs, semanticSpanAttrs(ctx, opResourcesRead)...)
	attrs = append(attrs, requestIDAttributes(req, false)...)
	if c.cfg.captureResourceBody {
		if params, ok := req.GetParams().(*sdkmcp.ReadResourceParams); ok {
			attrs = append(attrs, keyMCPResourceURI.String(params.URI))
		}
	}

	ctx, span := c.tracer.Start(ctx, spanName(opResourcesRead), trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(attrs...))
	defer span.End()

	start := time.Now()
	mAttrs := baseAttrs(opResourcesRead, transport, c.clientName)

	result, err := next(ctx, opResourcesRead, req)
	span.SetAttributes(c.cfg.operationConditionalAttrs(opResourcesRead, req, result, err)...)
	duration := time.Since(start)

	c.inst.resourceReads.Add(ctx, 1, metric.WithAttributes(mAttrs...))
	c.inst.resourceDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(mAttrs...))
	c.inst.requestDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(mAttrs...))

	finalizeSpan(span, err)
	return result, err
}

func (c *Last9MCPClient) handleClientPromptGet(ctx context.Context, next sdkmcp.MethodHandler, req sdkmcp.Request) (sdkmcp.Result, error) {
	serverName, transport := c.connInfo()

	attrs := []attribute.KeyValue{
		keyGenAISystem.String(genAISystem),
		keyMCPServerName.String(serverName),
		keyMCPServerTransport.String(transport),
		keyMCPClientName.String(c.clientName),
	}
	attrs = append(attrs, semanticSpanAttrs(ctx, opPromptsGet)...)
	attrs = append(attrs, requestIDAttributes(req, false)...)

	promptName := ""
	if c.cfg.capturePromptArgs {
		if params, ok := req.GetParams().(*sdkmcp.GetPromptParams); ok {
			promptName = params.Name
			attrs = append(attrs, keyMCPPromptName.String(promptName))
		}
	}

	sName := spanName(opPromptsGet)
	if promptName != "" {
		sName = promptGetSpanName(promptName)
	}

	ctx, span := c.tracer.Start(ctx, sName, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(attrs...))
	defer span.End()

	start := time.Now()
	mAttrs := promptAttrs(promptName, transport, c.clientName)

	result, err := next(ctx, opPromptsGet, req)
	span.SetAttributes(c.cfg.operationConditionalAttrs(opPromptsGet, req, result, err)...)
	duration := time.Since(start)

	c.inst.promptGets.Add(ctx, 1, metric.WithAttributes(mAttrs...))
	c.inst.promptDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(mAttrs...))
	c.inst.requestDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(baseAttrs(opPromptsGet, transport, c.clientName)...))

	finalizeSpan(span, err)
	return result, err
}

func (c *Last9MCPClient) handleClientSimpleOp(ctx context.Context, next sdkmcp.MethodHandler, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
	serverName, transport := c.connInfo()
	attrs := []attribute.KeyValue{
		keyGenAISystem.String(genAISystem),
		keyMCPServerName.String(serverName),
		keyMCPServerTransport.String(transport),
		keyMCPClientName.String(c.clientName),
	}
	attrs = append(attrs, semanticSpanAttrs(ctx, method)...)

	ctx, span := c.tracer.Start(ctx, spanName(method),
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attrs...),
	)
	defer span.End()

	start := time.Now()
	result, err := next(ctx, method, req)
	span.SetAttributes(c.cfg.operationConditionalAttrs(method, req, result, err)...)
	duration := time.Since(start)

	c.inst.requestDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(
		baseAttrs(method, transport, c.clientName)...,
	))

	finalizeSpan(span, err)
	return result, err
}

// mapClientTransport returns the transport string for the mcp.server.transport attribute.
func mapClientTransport(t sdkmcp.Transport) string {
	switch t.(type) {
	case *sdkmcp.StdioTransport:
		return "stdio"
	case *sdkmcp.StreamableClientTransport:
		return "streamable"
	case *sdkmcp.SSEClientTransport:
		return "sse"
	case *sdkmcp.CommandTransport:
		return "command"
	default:
		return "unknown"
	}
}
