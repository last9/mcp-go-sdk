package mcp

import (
	"context"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestServerSemanticConventionTelemetry(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := trace.NewTracerProvider(trace.WithSyncer(exp))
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
