package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestClassifyToolResult(t *testing.T) {
	tests := []struct {
		name        string
		result      sdkmcp.Result
		err         error
		wantSuccess bool
		wantStatus  string
		wantType    string
		wantMsg     string
	}{
		{"success", &sdkmcp.CallToolResult{}, nil, true, statusSuccess, "", ""},
		{"returned error", nil, errors.New("connection reset"), false, statusError, errTypeSystem, "connection reset"},
		{"invalid params", nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "missing city"}, false, statusError, errTypeUser, "missing city"},
		{"internal error", nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "handler failed"}, false, statusError, errTypeSystem, "handler failed"},
		{"cancelled", nil, context.Canceled, false, statusCancelled, errTypeCancelled, context.Canceled.Error()},
		{"wrapped cancellation", nil, fmt.Errorf("tool stopped: %w", context.Canceled), false, statusCancelled, errTypeCancelled, "tool stopped: context canceled"},
		{"deadline exceeded", nil, context.DeadlineExceeded, false, statusDeadlineExceeded, errTypeDeadlineExceeded, context.DeadlineExceeded.Error()},
		{"wrapped deadline", nil, fmt.Errorf("tool timed out: %w", context.DeadlineExceeded), false, statusDeadlineExceeded, errTypeDeadlineExceeded, "tool timed out: context deadline exceeded"},
		{"IsError with text", &sdkmcp.CallToolResult{IsError: true,
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "city not found"}}},
			nil, false, statusError, errTypeUser, "city not found"},
		{"IsError with no content", &sdkmcp.CallToolResult{IsError: true},
			nil, false, statusError, errTypeUser, ""},
		{"IsError with text after non-text content", &sdkmcp.CallToolResult{IsError: true,
			Content: []sdkmcp.Content{&sdkmcp.ImageContent{MIMEType: "image/png"}, &sdkmcp.TextContent{Text: "render failed"}}},
			nil, false, statusError, errTypeUser, "render failed"},
		{"IsError with only non-text content", &sdkmcp.CallToolResult{IsError: true,
			Content: []sdkmcp.Content{&sdkmcp.ImageContent{MIMEType: "image/png"}}},
			nil, false, statusError, errTypeUser, ""},
		{"IsError tagged system", &sdkmcp.CallToolResult{IsError: true,
			Meta:    sdkmcp.Meta{"last9/error-type": "system_error"},
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "upstream timeout"}}},
			nil, false, statusError, errTypeSystem, "upstream timeout"},
		{"IsError tagged user", &sdkmcp.CallToolResult{IsError: true,
			Meta: sdkmcp.Meta{"last9/error-type": "user_error"}},
			nil, false, statusError, errTypeUser, ""},
		{"IsError with unknown tag", &sdkmcp.CallToolResult{IsError: true,
			Meta: sdkmcp.Meta{"last9/error-type": "System_Error"}},
			nil, false, statusError, errTypeUser, ""},
		{"IsError with non-string tag", &sdkmcp.CallToolResult{IsError: true,
			Meta: sdkmcp.Meta{"last9/error-type": true}},
			nil, false, statusError, errTypeUser, ""},
		{"IsError with unrelated meta", &sdkmcp.CallToolResult{IsError: true,
			Meta: sdkmcp.Meta{"error_type": "system_error"}},
			nil, false, statusError, errTypeUser, ""},
		{"SystemErrorResult", SystemErrorResult("upstream returned 503"),
			nil, false, statusError, errTypeSystem, "upstream returned 503"},
		{"success tagged system", &sdkmcp.CallToolResult{
			Meta: sdkmcp.Meta{"last9/error-type": "system_error"}},
			nil, true, statusSuccess, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			success, status, errType, errMsg := classifyToolResult(tc.result, tc.err)
			if success != tc.wantSuccess || status != tc.wantStatus || errType != tc.wantType || errMsg != tc.wantMsg {
				t.Errorf("got (%v, %q, %q, %q), want (%v, %q, %q, %q)",
					success, status, errType, errMsg, tc.wantSuccess, tc.wantStatus, tc.wantType, tc.wantMsg)
			}
		})
	}
}

// The tag must survive the wire so instrumented clients classify the same way.
func TestSystemErrorResult_SurvivesJSONRoundTrip(t *testing.T) {
	data, err := json.Marshal(SystemErrorResult("upstream timeout"))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got sdkmcp.CallToolResult
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, _, errType, _ := classifyToolResult(&got, nil); errType != errTypeSystem {
		t.Errorf("errType after round trip: got %q, want %q (wire: %s)", errType, errTypeSystem, data)
	}
}
