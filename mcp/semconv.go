package mcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

func startOperationSpan(ctx context.Context, tracer trace.Tracer, name string, kind trace.SpanKind, req sdkmcp.Request, toolCall bool, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	attrs = append(attrs, requestIDAttributes(req, toolCall)...)
	return tracer.Start(ctx, name, trace.WithSpanKind(kind), trace.WithAttributes(attrs...))
}

// Semantic convention attribute keys.
//
// gen_ai.* keys follow the OpenTelemetry GenAI semantic conventions:
// https://opentelemetry.io/docs/specs/semconv/gen-ai/
//
// mcp.* keys are MCP-specific extensions that mirror and extend the GenAI
// conventions with protocol-level detail.
var (
	// MCP semantic conventions pinned to OpenTelemetry semconv v1.41.0.
	keyMCPMethodName      = attribute.Key("mcp.method.name")
	keyMCPProtocolVersion = attribute.Key("mcp.protocol.version")
	// GenAI standard keys
	keyGenAISystem        = attribute.Key("gen_ai.system")
	keyGenAIOperationName = attribute.Key("gen_ai.operation.name")
	keyGenAIToolName      = attribute.Key("gen_ai.tool.name")
	keyGenAIPromptName    = attribute.Key("gen_ai.prompt.name")
	keyGenAIToolCallID    = attribute.Key("gen_ai.tool.call.id")
	keyGenAIRequestModel  = attribute.Key("gen_ai.request.model")
	keyJSONRPCRequestID   = attribute.Key("jsonrpc.request.id")

	// MCP server identity
	keyMCPServerName      = attribute.Key("mcp.server.name")
	keyMCPServerVersion   = attribute.Key("mcp.server.version")
	keyMCPServerTransport = attribute.Key("mcp.server.transport")

	// MCP client identity
	keyMCPClientName     = attribute.Key("mcp.client.name")
	keyMCPClientVersion  = attribute.Key("mcp.client.version")
	keyMCPClientID       = attribute.Key("mcp.client.id")
	keyUserAgentOriginal = attribute.Key("user_agent.original")
	keyMCPSource         = attribute.Key("mcp.source")
	keyUserID            = attribute.Key("user.id")
	keyTokenKind         = attribute.Key("token.kind")

	// MCP session
	keyMCPTurnID = attribute.Key("mcp.turn.id")

	// MCP tool
	keyMCPToolName   = attribute.Key("mcp.tool.name")
	keyMCPToolCallID = attribute.Key("mcp.tool.call.id")

	// MCP resource
	keyMCPResourceURI  = attribute.Key("mcp.resource.uri")
	keyMCPResourceName = attribute.Key("mcp.resource.name")

	// MCP prompt
	keyMCPPromptName = attribute.Key("mcp.prompt.name")

	// MCP sampling
	keyMCPSamplingModel = attribute.Key("mcp.sampling.model")

	// MCP operation result
	keyMCPOperationStatus = attribute.Key("mcp.operation.status")
	keyMCPErrorType       = attribute.Key("mcp.error.type")
	keyMCPErrorMessage    = attribute.Key("mcp.error.message")
	keyErrorType          = attribute.Key("error.type")
	// keyRPCResponseStatusCode carries the JSON-RPC error code of a failed response.
	keyRPCResponseStatusCode = attribute.Key("rpc.response.status_code")
)

// gen_ai.system value for MCP.
const genAISystem = "mcp"

func genAIOperationAttrs(method string) []attribute.KeyValue {
	switch method {
	case opToolsCall:
		return []attribute.KeyValue{keyGenAIOperationName.String("execute_tool")}
	default:
		return nil
	}
}

type protocolVersionContextKey struct{}

func requestProtocolVersion(req sdkmcp.Request) string {
	if req == nil {
		return ""
	}
	if r, ok := req.(interface{ ProtocolVersion() string }); ok {
		if version := r.ProtocolVersion(); version != "" {
			return version
		}
	}
	if params := req.GetParams(); params != nil {
		if initialize, ok := params.(*sdkmcp.InitializeParams); ok {
			return initialize.ProtocolVersion
		}
		if version, ok := params.GetMeta()[sdkmcp.MetaKeyProtocolVersion].(string); ok {
			return version
		}
	}
	return ""
}

func protocolVersionFromTelemetryContext(ctx context.Context) string {
	version, _ := ctx.Value(protocolVersionContextKey{}).(string)
	return version
}

func semanticSpanAttrs(ctx context.Context, method string) []attribute.KeyValue {
	return operationAttrs(method, protocolVersionFromTelemetryContext(ctx))
}

func (c *config) operationDurationAttrs(method, protocolVersion string, req sdkmcp.Request, result sdkmcp.Result, err error) []attribute.KeyValue {
	attrs := operationAttrs(method, protocolVersion)
	return append(attrs, c.operationConditionalAttrs(method, req, result, err)...)
}

// operationConditionalAttrs returns request and outcome attributes shared by
// operation spans and duration points. Prompt names follow the prompt capture
// option because WithDisablePromptCapture is the prompt-name privacy opt-out.
func (c *config) operationConditionalAttrs(method string, req sdkmcp.Request, result sdkmcp.Result, err error) []attribute.KeyValue {
	var attrs []attribute.KeyValue
	if req != nil && req.GetParams() != nil {
		switch params := req.GetParams().(type) {
		case *sdkmcp.CallToolParamsRaw:
			if params.Name != "" {
				attrs = append(attrs, keyGenAIToolName.String(params.Name))
			}
		case *sdkmcp.GetPromptParams:
			if c.capturePromptArgs && params.Name != "" {
				attrs = append(attrs, keyGenAIPromptName.String(params.Name))
			}
		}
	}
	if errorType := operationErrorType(method, result, err); errorType != "" {
		attrs = append(attrs, keyErrorType.String(errorType))
	}
	if code, ok := jsonRPCErrorCode(err); ok {
		attrs = append(attrs, keyRPCResponseStatusCode.String(code))
	}
	return attrs
}

func operationErrorType(method string, result sdkmcp.Result, err error) string {
	if err != nil {
		if code, ok := jsonRPCErrorCode(err); ok {
			return code
		}
		return fmt.Sprintf("%T", err)
	}
	if method == opToolsCall {
		if success, _, _, _ := classifyToolResult(result, nil); !success {
			return errTypeTool
		}
	}
	return ""
}

// jsonRPCErrorCode returns the JSON-RPC error code carried by err, if any.
func jsonRPCErrorCode(err error) (string, bool) {
	var rpcErr *jsonrpc.Error
	if !errors.As(err, &rpcErr) {
		return "", false
	}
	return strconv.FormatInt(rpcErr.Code, 10), true
}

// MCP method strings as received in the receiving middleware.
const (
	opToolsCall          = "tools/call"
	opToolsList          = "tools/list"
	opResourcesRead      = "resources/read"
	opResourcesList      = "resources/list"
	opPromptsGet         = "prompts/get"
	opPromptsList        = "prompts/list"
	opSamplingCreate     = "sampling/createMessage"
	opCompletionComplete = "completion/complete"
	opInitialize         = "initialize"
	opServerDiscover     = "server/discover"
	opPing               = "ping"
)

// Error type values for mcp.error.type dimension.
const (
	errTypeTool             = "tool_error"
	errTypeUser             = "user_error"
	errTypeSystem           = "system_error"
	errTypeCancelled        = "cancelled"
	errTypeDeadlineExceeded = "deadline_exceeded"
)

// Status values for mcp.operation.status dimension.
const (
	statusSuccess          = "success"
	statusError            = "error"
	statusCancelled        = "cancelled"
	statusDeadlineExceeded = "deadline_exceeded"
)

// spanName returns the method for operations without a tool or prompt target.
func spanName(operation string) string { return operation }

// toolSpanName returns the canonical span name "mcp tools/call {tool_name}".
func toolSpanName(name string) string { return opToolsCall + " " + name }

// promptGetSpanName returns the canonical span name "mcp prompts/get {prompt_name}".
func promptGetSpanName(name string) string { return opPromptsGet + " " + name }
