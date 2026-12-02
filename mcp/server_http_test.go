package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel/attribute"
)

func TestNewStreamableHTTPHandlerSetsTransport(t *testing.T) {
	s, exp := testInfra(t)
	handler := s.NewStreamableHTTPHandler(&sdkmcp.StreamableHTTPOptions{Stateless: true})

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
	))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("tools/list: got HTTP %d, want 200; body: %s", recorder.Code, recorder.Body.String())
	}
	if s.transport() != "streamable" {
		t.Fatalf("server transport: got %q, want streamable", s.transport())
	}

	for _, span := range exp.GetSpans() {
		if span.Name == spanName(opToolsList) {
			requireAttr(t, span.Attributes, keyMCPServerTransport, "streamable")
			return
		}
	}
	t.Fatalf("span %q not found in %v", spanName(opToolsList), spanNames(exp.GetSpans()))
}

func TestStatelessStreamableHTTPInstrumentsOperationsWithoutActiveSession(t *testing.T) {
	s, exp := testInfra(t)
	if err := RegisterInstrumentedTool(s, &sdkmcp.Tool{Name: "number"},
		func(context.Context, *sdkmcp.CallToolRequest, struct{}) (*sdkmcp.CallToolResult, any, error) {
			return &sdkmcp.CallToolResult{}, map[string]any{"value": json.Number("9007199254740993")}, nil
		}); err != nil {
		t.Fatalf("RegisterInstrumentedTool: %v", err)
	}
	s.Server.AddResource(&sdkmcp.Resource{Name: "readme", URI: "test://readme"},
		func(context.Context, *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
			return &sdkmcp.ReadResourceResult{Contents: []*sdkmcp.ResourceContents{{URI: "test://readme", Text: "ok"}}}, nil
		})
	s.Server.AddPrompt(&sdkmcp.Prompt{Name: "hello", Arguments: []*sdkmcp.PromptArgument{{Name: "name", Required: true}}},
		func(context.Context, *sdkmcp.GetPromptRequest) (*sdkmcp.GetPromptResult, error) {
			return &sdkmcp.GetPromptResult{}, nil
		})

	httpServer := httptest.NewServer(s.NewStreamableHTTPHandler(&sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	defer httpServer.Close()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
	session, err := client.Connect(context.Background(), &sdkmcp.StreamableClientTransport{Endpoint: httpServer.URL}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	toolResult, err := session.CallTool(context.Background(), &sdkmcp.CallToolParams{Name: "number"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	value := toolResult.StructuredContent.(map[string]any)["value"]
	if value != json.Number("9007199254740993") {
		t.Fatalf("structured value = %#v (%T), want lossless json.Number", value, value)
	}
	if _, err := session.ReadResource(context.Background(), &sdkmcp.ReadResourceParams{URI: "test://readme"}); err != nil {
		t.Fatalf("ReadResource: %v", err)
	}
	if _, err := session.GetPrompt(context.Background(), &sdkmcp.GetPromptParams{Name: "hello"}); err == nil {
		t.Fatal("GetPrompt without required argument succeeded")
	}
	if ids := s.sessions.allClientIDs(); len(ids) != 0 {
		t.Fatalf("stateless traffic retained active sessions: %v", ids)
	}

	found := map[string]bool{}
	for _, span := range exp.GetSpans() {
		if span.Name == toolSpanName("number") || span.Name == spanName(opResourcesRead) || span.Name == promptGetSpanName("hello") || span.Name == spanName(opServerDiscover) {
			found[span.Name] = true
			requireAttr(t, span.Attributes, keyJSONRPCRequestID, findAttrString(t, span.Attributes, keyJSONRPCRequestID))
		}
		if span.Name == toolSpanName("number") {
			requestID := findAttrString(t, span.Attributes, keyJSONRPCRequestID)
			requireAttr(t, span.Attributes, keyMCPToolCallID, requestID)
			requireAttr(t, span.Attributes, keyGenAIToolCallID, requestID)
		}
		if span.Name == promptGetSpanName("hello") {
			requireAttr(t, span.Attributes, keyMCPErrorType, errTypeUser)
		}
	}
	for _, name := range []string{toolSpanName("number"), spanName(opResourcesRead), promptGetSpanName("hello"), spanName(opServerDiscover)} {
		if !found[name] {
			t.Errorf("missing span %q; got %v", name, spanNames(exp.GetSpans()))
		}
	}
}

func findAttrString(t *testing.T, attrs []attribute.KeyValue, key attribute.Key) string {
	t.Helper()
	value, ok := findAttr(attrs, key)
	if !ok || value.AsString() == "" {
		t.Fatalf("missing non-empty attribute %q", key)
	}
	return value.AsString()
}
