package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestServerCachePolicyPreservesInstrumentation(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	s, err := NewServerWithOptions("test-server", "1.0.0",
		WithSkipProviderInit(),
		WithSetCacheable(func(_ context.Context, _ sdkmcp.Request, cacheable *sdkmcp.Cacheable) {
			cacheable.TTLMs = 60_000
			cacheable.CacheScope = "private"
		}),
	)
	if err != nil {
		t.Fatalf("NewServerWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })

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
	var response struct {
		Result struct {
			TTLMs      int    `json:"ttlMs"`
			CacheScope string `json:"cacheScope"`
		} `json:"result"`
	}
	responseJSON := strings.TrimPrefix(strings.TrimSpace(recorder.Body.String()), "event: message\ndata: ")
	if err := json.Unmarshal([]byte(responseJSON), &response); err != nil {
		t.Fatalf("decode tools/list response: %v; body: %s", err, recorder.Body.String())
	}
	if response.Result.TTLMs != 60_000 || response.Result.CacheScope != "private" {
		t.Fatalf("cache policy: got ttlMs=%d cacheScope=%q, want 60000/private", response.Result.TTLMs, response.Result.CacheScope)
	}

	for _, span := range exp.GetSpans() {
		if span.Name == spanName(opToolsList) {
			return
		}
	}
	t.Fatalf("instrumentation middleware did not emit span %q; spans: %v", spanName(opToolsList), spanNames(exp.GetSpans()))
}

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
