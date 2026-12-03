package mcp

import (
	"context"
	"fmt"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestNonToolCancellationOutcomeOnClientAndServer(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus string
		wantType   string
	}{
		{name: "cancelled", err: fmt.Errorf("resource read: %w", context.Canceled), wantStatus: statusCancelled, wantType: errTypeCancelled},
		{name: "deadline exceeded", err: fmt.Errorf("resource read: %w", context.DeadlineExceeded), wantStatus: statusDeadlineExceeded, wantType: errTypeDeadlineExceeded},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler := func(context.Context, string, sdkmcp.Request) (sdkmcp.Result, error) {
				return nil, tc.err
			}
			req := &sdkmcp.ReadResourceRequest{Params: &sdkmcp.ReadResourceParams{URI: "file:///data.txt"}}

			t.Run("client", func(t *testing.T) {
				client, exporter := testClientInfra(t)
				_, _ = client.handleClientResourceRead(context.Background(), handler, req)

				spans := exporter.GetSpans()
				if len(spans) != 1 {
					t.Fatalf("expected 1 span, got %v", spanNames(spans))
				}
				requireAttr(t, spans[0].Attributes, keyMCPOperationStatus, tc.wantStatus)
				requireAttr(t, spans[0].Attributes, keyMCPErrorType, tc.wantType)
			})

			t.Run("server", func(t *testing.T) {
				server, exporter := testInfra(t)
				ctx := withTestClient(context.Background(), server, "c1", "test-client")
				_, _ = server.handleResourcesRead(ctx, handler, req)

				spans := exporter.GetSpans()
				if len(spans) != 1 {
					t.Fatalf("expected 1 span, got %v", spanNames(spans))
				}
				requireAttr(t, spans[0].Attributes, keyMCPOperationStatus, tc.wantStatus)
				requireAttr(t, spans[0].Attributes, keyMCPErrorType, tc.wantType)
			})
		})
	}
}
