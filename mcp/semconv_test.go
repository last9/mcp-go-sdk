package mcp

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	oteltrace "go.opentelemetry.io/otel/trace"
)

func TestServerHandshakeProtocolTelemetry(t *testing.T) {
	for _, tc := range []struct{ version, method string }{
		{"2025-11-25", "initialize"},
		{"2026-07-28", "server/discover"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			exp := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			oldTracer, oldMeter := otel.GetTracerProvider(), otel.GetMeterProvider()
			otel.SetTracerProvider(tp)
			otel.SetMeterProvider(mp)
			t.Cleanup(func() {
				otel.SetTracerProvider(oldTracer)
				otel.SetMeterProvider(oldMeter)
				_ = tp.Shutdown(context.Background())
				_ = mp.Shutdown(context.Background())
			})
			s, err := NewServerWithOptions("test-server", "1", WithSkipProviderInit())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
			host := httptest.NewServer(s.NewStreamableHTTPHandler(&sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
			defer host.Close()
			client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "handshake-test", Version: "1"}, nil)
			session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{Endpoint: host.URL}, &sdkmcp.ClientSessionOptions{ProtocolVersion: tc.version})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			foundSpan := false
			for _, span := range exp.GetSpans() {
				if span.Name == tc.method {
					foundSpan = true
					requireAttr(t, span.Attributes, keyMCPProtocolVersion, tc.version)
				}
			}
			var metrics metricdata.ResourceMetrics
			if err := reader.Collect(ctx, &metrics); err != nil {
				t.Fatal(err)
			}
			foundDuration := false
			for _, scope := range metrics.ScopeMetrics {
				for _, metric := range scope.Metrics {
					if metric.Name != "mcp.server.operation.duration" {
						continue
					}
					for _, point := range metric.Data.(metricdata.Histogram[float64]).DataPoints {
						if operation, _ := point.Attributes.Value(keyMCPMethodName); operation.AsString() == tc.method {
							foundDuration = true
							requireAttr(t, point.Attributes.ToSlice(), keyMCPProtocolVersion, tc.version)
						}
					}
				}
			}
			if !foundSpan || !foundDuration {
				t.Fatalf("handshake telemetry missing: span=%v duration=%v", foundSpan, foundDuration)
			}
		})
	}
}

func TestServerSemanticConventionTelemetry(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	reader := sdkmetric.NewManualReader()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	s, err := NewServerWithOptions("test-server", "1.0", WithSkipProviderInit())
	if err != nil {
		t.Fatal(err)
	}
	req := &sdkmcp.CallToolRequest{Params: &sdkmcp.CallToolParamsRaw{
		Name: "weather",
		Meta: sdkmcp.Meta{sdkmcp.MetaKeyProtocolVersion: "2026-07-28"},
	}}
	if _, err := s.requestMiddleware(noop)(context.Background(), opToolsCall, req); err != nil {
		t.Fatal(err)
	}

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got spans %v, want one", spanNames(spans))
	}
	if got, want := spans[0].Name, "tools/call weather"; got != want {
		t.Errorf("span name = %q, want %q", got, want)
	}
	requireAttr(t, spans[0].Attributes, keyMCPMethodName, opToolsCall)
	requireAttr(t, spans[0].Attributes, keyMCPProtocolVersion, "2026-07-28")
	if _, ok := findAttr(spans[0].Attributes, keyMCPClientID); ok {
		t.Error("stateless span emitted mcp.client.id")
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	found := false
	legacyFound := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "mcp.server.request.duration.seconds" {
				legacyFound = true
			}
			if m.Name != "mcp.server.operation.duration" {
				continue
			}
			found = true
			if m.Unit != "s" {
				t.Errorf("unit = %q, want s", m.Unit)
			}
			h := m.Data.(metricdata.Histogram[float64])
			if len(h.DataPoints) != 1 {
				t.Fatalf("data points = %d, want 1", len(h.DataPoints))
			}
			want := []float64{0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10, 30, 60, 120, 300}
			if got := h.DataPoints[0].Bounds; !equalFloat64s(got, want) {
				t.Errorf("bounds = %v, want %v", got, want)
			}
			requireAttr(t, h.DataPoints[0].Attributes.ToSlice(), keyMCPMethodName, opToolsCall)
		}
	}
	if !found {
		t.Error("missing mcp.server.operation.duration")
	}
	if !legacyFound {
		t.Error("default configuration did not emit legacy request duration")
	}
}

func TestClientSemanticConventionDuration(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	c, err := NewClientWithOptions("test-client", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
	if err != nil {
		t.Fatal(err)
	}
	req := &sdkmcp.CallToolRequest{Params: &sdkmcp.CallToolParamsRaw{
		Name: "weather",
		Meta: sdkmcp.Meta{sdkmcp.MetaKeyProtocolVersion: "2026-07-28"},
	}}
	if _, err := c.clientMiddleware(noop)(context.Background(), opToolsCall, req); err != nil {
		t.Fatal(err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "mcp.server.request.duration.seconds" {
				t.Error("legacy metric emitted when disabled")
			}
			if m.Name == "mcp.client.operation.duration" {
				found = true
				h := m.Data.(metricdata.Histogram[float64])
				want := []float64{0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10, 30, 60, 120, 300}
				if got := h.DataPoints[0].Bounds; !equalFloat64s(got, want) {
					t.Errorf("bounds = %v, want %v", got, want)
				}
				requireAttr(t, h.DataPoints[0].Attributes.ToSlice(), keyMCPMethodName, opToolsCall)
				requireAttr(t, h.DataPoints[0].Attributes.ToSlice(), keyMCPProtocolVersion, "2026-07-28")
			}
		}
	}
	if !found {
		t.Error("missing mcp.client.operation.duration")
	}
}

func TestClientSemanticConventionDurationUsesNegotiatedProtocol(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	c, err := NewClientWithOptions("test-client", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.protocolVersion = "2025-11-25"
	c.mu.Unlock()

	req := &sdkmcp.CallToolRequest{Params: &sdkmcp.CallToolParamsRaw{Name: "weather"}}
	if _, err := c.clientMiddleware(noop)(context.Background(), opToolsCall, req); err != nil {
		t.Fatal(err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "mcp.client.operation.duration" {
				h := m.Data.(metricdata.Histogram[float64])
				requireAttr(t, h.DataPoints[0].Attributes.ToSlice(), keyMCPProtocolVersion, "2025-11-25")
				return
			}
		}
	}
	t.Fatal("missing mcp.client.operation.duration")
}

func TestUntargetedSpanNameIsMethod(t *testing.T) {
	if got, want := spanName(opResourcesRead), "resources/read"; got != want {
		t.Fatalf("span name = %q, want %q", got, want)
	}
}

func TestGenAIOperationNameMatrix(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		request   sdkmcp.Request
		operation string
	}{
		{name: "tool", method: opToolsCall, request: &sdkmcp.CallToolRequest{Params: &sdkmcp.CallToolParamsRaw{Name: "weather"}}, operation: "execute_tool"},
		{name: "resource", method: opResourcesRead, request: &sdkmcp.ReadResourceRequest{Params: &sdkmcp.ReadResourceParams{URI: "file:///weather"}}},
		{name: "prompt", method: opPromptsGet, request: &sdkmcp.GetPromptRequest{Params: &sdkmcp.GetPromptParams{Name: "weather"}}},
		{name: "initialize", method: opInitialize, request: initializeRequest()},
		{name: "ping", method: opPing, request: &sdkmcp.ReadResourceRequest{Params: &sdkmcp.ReadResourceParams{}}},
		{name: "sampling", method: opSamplingCreate, request: samplingRequest()},
	}

	for _, side := range []string{"server", "client"} {
		for _, tt := range tests {
			t.Run(side+"/"+tt.name, func(t *testing.T) {
				exp := tracetest.NewInMemoryExporter()
				tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
				reader := sdkmetric.NewManualReader()
				otel.SetTracerProvider(tp)
				otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
				t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

				var invoke sdkmcp.MethodHandler
				metricName := "mcp." + side + ".operation.duration"
				if side == "server" {
					s, err := NewServerWithOptions("test-server", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
					if err != nil {
						t.Fatal(err)
					}
					invoke = s.requestMiddleware(noop)
				} else {
					c, err := NewClientWithOptions("test-client", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
					if err != nil {
						t.Fatal(err)
					}
					invoke = c.clientMiddleware(noop)
				}

				if _, err := invoke(context.Background(), tt.method, tt.request); err != nil {
					t.Fatal(err)
				}
				spans := exp.GetSpans()
				if len(spans) != 1 {
					t.Fatalf("got spans %v, want one", spanNames(spans))
				}
				assertGenAIOperationName(t, spans[0].Attributes, tt.operation)
				assertGenAIOperationName(t, operationDurationAttrsForTest(t, reader, metricName), tt.operation)
			})
		}
	}
}

func TestSimpleOperationRequestID(t *testing.T) {
	requestID, err := jsonrpc.MakeID("request-42")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		server sdkmcp.Request
		client sdkmcp.Request
		wantID string
	}{
		{
			name:   "request",
			server: &sdkmcp.ListToolsRequest{ID: requestID, Params: &sdkmcp.ListToolsParams{}},
			client: &sdkmcp.ListRootsRequest{ID: requestID, Params: &sdkmcp.ListRootsParams{}},
			wantID: "request-42",
		},
		{
			name:   "notification",
			server: &sdkmcp.ProgressNotificationServerRequest{Params: &sdkmcp.ProgressNotificationParams{}},
			client: &sdkmcp.ProgressNotificationClientRequest{Params: &sdkmcp.ProgressNotificationParams{}},
		},
	}

	for _, side := range []string{"server", "client"} {
		for _, tt := range tests {
			t.Run(side+"/"+tt.name, func(t *testing.T) {
				exp := tracetest.NewInMemoryExporter()
				tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
				otel.SetTracerProvider(tp)
				t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

				method := opToolsList
				req := tt.server
				var invoke sdkmcp.MethodHandler
				if side == "server" {
					s, err := NewServerWithOptions("test-server", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
					if err != nil {
						t.Fatal(err)
					}
					invoke = s.requestMiddleware(noop)
				} else {
					method = opPing
					req = tt.client
					c, err := NewClientWithOptions("test-client", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
					if err != nil {
						t.Fatal(err)
					}
					invoke = c.clientMiddleware(noop)
				}

				if _, err := invoke(context.Background(), method, req); err != nil {
					t.Fatal(err)
				}
				spans := exp.GetSpans()
				if len(spans) != 1 {
					t.Fatalf("got spans %v, want one", spanNames(spans))
				}
				got, ok := findAttr(spans[0].Attributes, keyJSONRPCRequestID)
				if tt.wantID == "" {
					if ok {
						t.Errorf("%s = %q, want omitted", keyJSONRPCRequestID, got.AsString())
					}
				} else if !ok {
					t.Errorf("missing %s", keyJSONRPCRequestID)
				} else if got.AsString() != tt.wantID {
					t.Errorf("%s = %q, want %q", keyJSONRPCRequestID, got.AsString(), tt.wantID)
				}
			})
		}
	}
}

func TestSpecialServerOperationRequestID(t *testing.T) {
	requestID, err := jsonrpc.MakeID("request-42")
	if err != nil {
		t.Fatal(err)
	}
	initialize := initializeRequest()
	initialize.ID = requestID
	sampling := samplingRequest()
	sampling.ID = requestID

	for _, tt := range []struct {
		name    string
		method  string
		request sdkmcp.Request
	}{
		{name: "initialize", method: opInitialize, request: initialize},
		{name: "sampling", method: opSamplingCreate, request: sampling},
	} {
		t.Run(tt.name, func(t *testing.T) {
			exp := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
			otel.SetTracerProvider(tp)
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

			s, err := NewServerWithOptions("test-server", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.requestMiddleware(noop)(context.Background(), tt.method, tt.request); err != nil {
				t.Fatal(err)
			}
			spans := exp.GetSpans()
			if len(spans) != 1 {
				t.Fatalf("got spans %v, want one", spanNames(spans))
			}
			requireAttr(t, spans[0].Attributes, keyJSONRPCRequestID, "request-42")
		})
	}
}

func assertGenAIOperationName(t *testing.T, attrs []attribute.KeyValue, want string) {
	t.Helper()
	got, ok := findAttr(attrs, keyGenAIOperationName)
	if want == "" {
		if ok {
			t.Errorf("%s = %q, want omitted", keyGenAIOperationName, got.AsString())
		}
		return
	}
	if !ok {
		t.Fatalf("missing %s", keyGenAIOperationName)
	}
	if got.AsString() != want {
		t.Errorf("%s = %q, want %q", keyGenAIOperationName, got.AsString(), want)
	}
}

// conditionalAttrKeys are the request and outcome attributes the shared
// builder may emit; each matrix row lists the ones it expects and every other
// key must be omitted.
var conditionalAttrKeys = []attribute.Key{keyGenAIToolName, keyGenAIPromptName, keyErrorType, rpcResponseStatusCode}

const rpcResponseStatusCode = attribute.Key("rpc.response.status_code")

func TestOperationConditionalAttributes(t *testing.T) {
	toolReq := &sdkmcp.CallToolRequest{Params: &sdkmcp.CallToolParamsRaw{Name: "weather"}}
	promptReq := &sdkmcp.GetPromptRequest{Params: &sdkmcp.GetPromptParams{Name: "customer-summary"}}
	resourceReq := &sdkmcp.ReadResourceRequest{Params: &sdkmcp.ReadResourceParams{URI: "file:///weather"}}
	invalidParams := &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid params"}
	noPromptCapture := []Option{WithDisablePromptCapture()}
	tests := []struct {
		name   string
		opts   []Option
		method string
		req    sdkmcp.Request
		result sdkmcp.Result
		err    error
		want   map[attribute.Key]string
	}{
		{name: "tool success", method: opToolsCall, req: toolReq, result: &sdkmcp.CallToolResult{},
			want: map[attribute.Key]string{keyGenAIToolName: "weather"}},
		{name: "tool IsError", method: opToolsCall, req: toolReq, result: &sdkmcp.CallToolResult{IsError: true},
			want: map[attribute.Key]string{keyGenAIToolName: "weather", keyErrorType: errTypeTool}},
		{name: "tool JSON-RPC error", method: opToolsCall, req: toolReq, err: invalidParams,
			want: map[attribute.Key]string{keyGenAIToolName: "weather", keyErrorType: "-32602", rpcResponseStatusCode: "-32602"}},
		{name: "prompt success", method: opPromptsGet, req: promptReq, result: &sdkmcp.GetPromptResult{},
			want: map[attribute.Key]string{keyGenAIPromptName: "customer-summary"}},
		{name: "prompt JSON-RPC error", method: opPromptsGet, req: promptReq, err: invalidParams,
			want: map[attribute.Key]string{keyGenAIPromptName: "customer-summary", keyErrorType: "-32602", rpcResponseStatusCode: "-32602"}},
		{name: "prompt capture disabled", opts: noPromptCapture, method: opPromptsGet, req: promptReq, result: &sdkmcp.GetPromptResult{},
			want: map[attribute.Key]string{}},
		{name: "prompt capture disabled JSON-RPC error", opts: noPromptCapture, method: opPromptsGet, req: promptReq, err: invalidParams,
			want: map[attribute.Key]string{keyErrorType: "-32602", rpcResponseStatusCode: "-32602"}},
		{name: "resource non-RPC failure", method: opResourcesRead, req: resourceReq, err: errors.New("disk unavailable"),
			want: map[attribute.Key]string{keyErrorType: "*errors.errorString"}},
	}
	for _, side := range []string{"server", "client"} {
		for _, tt := range tests {
			t.Run(side+"/"+tt.name, func(t *testing.T) {
				exp := tracetest.NewInMemoryExporter()
				tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
				reader := sdkmetric.NewManualReader()
				otel.SetTracerProvider(tp)
				otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
				t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
				next := func(context.Context, string, sdkmcp.Request) (sdkmcp.Result, error) { return tt.result, tt.err }
				opts := append([]Option{WithSkipProviderInit(), WithDisableLegacyTelemetry()}, tt.opts...)
				var invoke sdkmcp.MethodHandler
				metricName := "mcp." + side + ".operation.duration"
				if side == "server" {
					s, err := NewServerWithOptions("test-server", "1.0", opts...)
					if err != nil {
						t.Fatal(err)
					}
					invoke = s.requestMiddleware(next)
				} else {
					c, err := NewClientWithOptions("test-client", "1.0", opts...)
					if err != nil {
						t.Fatal(err)
					}
					invoke = c.clientMiddleware(next)
				}
				_, _ = invoke(context.Background(), tt.method, tt.req)
				spans := exp.GetSpans()
				if len(spans) != 1 {
					t.Fatalf("got spans %v, want one", spanNames(spans))
				}
				assertConditionalAttrs(t, "span", spans[0].Attributes, tt.want)
				assertConditionalAttrs(t, metricName, operationDurationAttrsForTest(t, reader, metricName), tt.want)
			})
		}
	}
}

// TestOperationOutcomeFinalizesSpan checks that every instrumented handler
// sets error.type and the span status together, so error-rate queries on
// either signal agree.
func TestOperationOutcomeFinalizesSpan(t *testing.T) {
	methods := []struct {
		name   string
		method string
		req    sdkmcp.Request
	}{
		{name: "initialize", method: opInitialize, req: initializeRequest()},
		{name: "discover", method: opServerDiscover, req: &sdkmcp.DiscoverRequest{Params: &sdkmcp.DiscoverParams{}}},
		{name: "tool", method: opToolsCall, req: &sdkmcp.CallToolRequest{Params: &sdkmcp.CallToolParamsRaw{Name: "weather"}}},
		{name: "resource", method: opResourcesRead, req: &sdkmcp.ReadResourceRequest{Params: &sdkmcp.ReadResourceParams{URI: "file:///weather"}}},
		{name: "prompt", method: opPromptsGet, req: &sdkmcp.GetPromptRequest{Params: &sdkmcp.GetPromptParams{Name: "weather"}}},
		{name: "sampling", method: opSamplingCreate, req: samplingRequest()},
		{name: "ping", method: opPing, req: &sdkmcp.ReadResourceRequest{Params: &sdkmcp.ReadResourceParams{}}},
	}
	outcomes := []struct {
		name          string
		err           error
		wantStatus    codes.Code
		wantErrorType string
	}{
		{name: "success", wantStatus: codes.Ok},
		{name: "JSON-RPC error", err: &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid params"}, wantStatus: codes.Error, wantErrorType: "-32602"},
		{name: "non-RPC error", err: errors.New("disk unavailable"), wantStatus: codes.Error, wantErrorType: "*errors.errorString"},
	}
	for _, side := range []string{"server", "client"} {
		for _, m := range methods {
			if side == "client" && m.method == opServerDiscover {
				continue // only servers receive discover
			}
			for _, o := range outcomes {
				t.Run(side+"/"+m.name+"/"+o.name, func(t *testing.T) {
					exp := tracetest.NewInMemoryExporter()
					tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
					otel.SetTracerProvider(tp)
					t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
					next := func(context.Context, string, sdkmcp.Request) (sdkmcp.Result, error) {
						if m.method == opToolsCall && o.err == nil {
							return &sdkmcp.CallToolResult{}, nil
						}
						return nil, o.err
					}
					var invoke sdkmcp.MethodHandler
					if side == "server" {
						s, err := NewServerWithOptions("test-server", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
						if err != nil {
							t.Fatal(err)
						}
						invoke = s.requestMiddleware(next)
					} else {
						c, err := NewClientWithOptions("test-client", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
						if err != nil {
							t.Fatal(err)
						}
						invoke = c.clientMiddleware(next)
					}
					_, _ = invoke(context.Background(), m.method, m.req)
					spans := exp.GetSpans()
					if len(spans) != 1 {
						t.Fatalf("got spans %v, want one", spanNames(spans))
					}
					if got := spans[0].Status.Code; got != o.wantStatus {
						t.Errorf("span status = %v, want %v", got, o.wantStatus)
					}
					got, ok := findAttr(spans[0].Attributes, keyErrorType)
					switch {
					case o.wantErrorType == "" && ok:
						t.Errorf("%s = %q, want omitted", keyErrorType, got.AsString())
					case o.wantErrorType != "" && !ok:
						t.Errorf("missing %s", keyErrorType)
					case ok && got.AsString() != o.wantErrorType:
						t.Errorf("%s = %q, want %q", keyErrorType, got.AsString(), o.wantErrorType)
					}
				})
			}
		}
	}
}

func assertConditionalAttrs(t *testing.T, source string, attrs []attribute.KeyValue, want map[attribute.Key]string) {
	t.Helper()
	for _, key := range conditionalAttrKeys {
		got, ok := findAttr(attrs, key)
		wantValue, wanted := want[key]
		switch {
		case !wanted && ok:
			t.Errorf("%s: %s = %q, want omitted", source, key, got.AsString())
		case wanted && !ok:
			t.Errorf("%s: missing %s", source, key)
		case wanted && got.AsString() != wantValue:
			t.Errorf("%s: %s = %q, want %q", source, key, got.AsString(), wantValue)
		}
	}
}

func TestToolSpanKinds(t *testing.T) {
	for _, side := range []string{"server", "client"} {
		t.Run(side, func(t *testing.T) {
			exp := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
			otel.SetTracerProvider(tp)
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

			req := &sdkmcp.CallToolRequest{Params: &sdkmcp.CallToolParamsRaw{Name: "weather"}}
			var invoke sdkmcp.MethodHandler
			var want oteltrace.SpanKind
			if side == "server" {
				s, err := NewServerWithOptions("test-server", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
				if err != nil {
					t.Fatal(err)
				}
				invoke = s.requestMiddleware(noop)
				want = oteltrace.SpanKindServer
			} else {
				c, err := NewClientWithOptions("test-client", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
				if err != nil {
					t.Fatal(err)
				}
				invoke = c.clientMiddleware(noop)
				want = oteltrace.SpanKindClient
			}

			if _, err := invoke(context.Background(), opToolsCall, req); err != nil {
				t.Fatal(err)
			}
			spans := exp.GetSpans()
			if len(spans) != 1 {
				t.Fatalf("got spans %v, want one", spanNames(spans))
			}
			if got := spans[0].SpanKind; got != want {
				t.Errorf("span kind = %v, want %v", got, want)
			}
		})
	}
}

func TestToolIsErrorSemanticConventionTelemetry(t *testing.T) {
	for _, side := range []string{"server", "client"} {
		t.Run(side, func(t *testing.T) {
			exp := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
			reader := sdkmetric.NewManualReader()
			otel.SetTracerProvider(tp)
			otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

			req := &sdkmcp.CallToolRequest{Params: &sdkmcp.CallToolParamsRaw{Name: "weather"}}
			next := func(context.Context, string, sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{IsError: true}, nil
			}
			var invoke sdkmcp.MethodHandler
			metricName := "mcp." + side + ".operation.duration"
			if side == "server" {
				s, err := NewServerWithOptions("test-server", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
				if err != nil {
					t.Fatal(err)
				}
				invoke = s.requestMiddleware(next)
			} else {
				c, err := NewClientWithOptions("test-client", "1.0", WithSkipProviderInit(), WithDisableLegacyTelemetry())
				if err != nil {
					t.Fatal(err)
				}
				invoke = c.clientMiddleware(next)
			}

			if _, err := invoke(context.Background(), opToolsCall, req); err != nil {
				t.Fatal(err)
			}
			spans := exp.GetSpans()
			if len(spans) != 1 {
				t.Fatalf("got spans %v, want one", spanNames(spans))
			}
			requireAttr(t, spans[0].Attributes, keyGenAIOperationName, "execute_tool")
			requireAttr(t, spans[0].Attributes, keyErrorType, "tool_error")

			attrs := operationDurationAttrsForTest(t, reader, metricName)
			requireAttr(t, attrs, keyGenAIOperationName, "execute_tool")
			requireAttr(t, attrs, keyErrorType, "tool_error")
		})
	}
}

func operationDurationAttrsForTest(t *testing.T, reader *sdkmetric.ManualReader, name string) []attribute.KeyValue {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == name {
				return m.Data.(metricdata.Histogram[float64]).DataPoints[0].Attributes.ToSlice()
			}
		}
	}
	t.Fatalf("missing %s", name)
	return nil
}

func equalFloat64s(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
