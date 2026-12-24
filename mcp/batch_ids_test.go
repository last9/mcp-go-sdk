package mcp

import (
	"bufio"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type batchSession struct {
	t       *testing.T
	in      io.WriteCloser
	replies chan string
	served  chan error
	started chan struct{}
	release chan struct{}
}

// startBatchSession serves a "slow" tool that runs until release receives.
func startBatchSession(t *testing.T, version string) *batchSession {
	t.Helper()
	srv := newUnmanagedServer(t)
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	stdin, in := io.Pipe()
	out, stdout := io.Pipe()
	s := &batchSession{
		t: t, in: in,
		replies: make(chan string, 16),
		served:  make(chan error, 1),
		started: make(chan struct{}, 4),
		release: make(chan struct{}, 4),
	}
	RegisterInstrumentedTool(srv, &sdkmcp.Tool{Name: "slow"}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ struct{}) (*sdkmcp.CallToolResult, any, error) {
		s.started <- struct{}{}
		select {
		case <-s.release:
		case <-t.Context().Done():
		}
		return &sdkmcp.CallToolResult{}, nil, nil
	})
	go func() {
		s.served <- srv.Serve(t.Context(), &sdkmcp.IOTransport{Reader: stdin, Writer: stdout})
		stdout.Close()
	}()
	go func() {
		defer close(s.replies)
		lines := bufio.NewScanner(out)
		for lines.Scan() {
			s.replies <- lines.Text()
		}
	}()
	t.Cleanup(func() { in.Close() })

	s.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"c","version":"0"}}}`)
	if reply := s.next(); !strings.Contains(reply, `"protocolVersion":"`+version+`"`) {
		t.Fatalf("initialize reply = %s", reply)
	}
	s.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	return s
}

func (s *batchSession) send(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.in, line+"\n"); err != nil {
		s.t.Fatalf("send %s: %v", line, err)
	}
}

func (s *batchSession) next() string {
	s.t.Helper()
	select {
	case reply, ok := <-s.replies:
		if !ok {
			s.t.Fatalf("session ended: %v", <-s.served)
		}
		return reply
	case <-time.After(10 * time.Second):
		s.t.Fatal("no reply")
	}
	return ""
}

func (s *batchSession) expect(want string) {
	s.t.Helper()
	if got := s.next(); got != want {
		s.t.Fatalf("reply = %s\nwant    %s", got, want)
	}
}

func (s *batchSession) waitStarted() {
	s.t.Helper()
	select {
	case <-s.started:
	case <-time.After(10 * time.Second):
		s.t.Fatal("slow tool never started")
	}
}

func TestServeRejectsBatchReusingUnansweredID(t *testing.T) {
	const slow = `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"slow","arguments":{}}}`
	const ping5 = `{"jsonrpc":"2.0","id":5,"method":"ping"}`
	const ping6 = `{"jsonrpc":"2.0","id":6,"method":"ping"}`
	const rejected5 = `{"jsonrpc":"2.0","error":{"code":-32600,"message":"invalid request: batch rejected: request ID 5 already in use"}}`
	const rejected6 = `{"jsonrpc":"2.0","error":{"code":-32600,"message":"invalid request: batch rejected: request ID 6 already in use"}}`
	const slowResult = `{"jsonrpc":"2.0","id":5,"result":{"content":[]}}`

	for _, tc := range []struct{ name, first, second, reply, firstReply string }{
		{"only call", "[" + slow + "]", "[" + ping5 + "]", rejected5, "[" + slowResult + "]"},
		{"after a new ID", "[" + slow + "]", "[" + ping6 + "," + ping5 + "]", rejected5, "[" + slowResult + "]"},
		{"indented", "[" + slow + "]", " \t[" + ping5 + "]", rejected5, "[" + slowResult + "]"},
		{"finished call in an unfinished batch", "[" + ping6 + "," + slow + "]", "[" + ping6 + "]", rejected6, `[{"jsonrpc":"2.0","id":6,"result":{}},` + slowResult + "]"},
		{"string ID is different", "[" + slow + "]", `[{"jsonrpc":"2.0","id":"5","method":"ping"}]`, `[{"jsonrpc":"2.0","id":"5","result":{}}]`, "[" + slowResult + "]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startBatchSession(t, "2025-03-26")
			s.send(tc.first)
			s.waitStarted()
			s.send(tc.second)
			s.expect(tc.reply)

			s.send(`{"jsonrpc":"2.0","id":7,"method":"ping"}`)
			s.expect(`{"jsonrpc":"2.0","id":7,"result":{}}`)
			s.release <- struct{}{}
			s.expect(tc.firstReply)

			// Answered and rejected IDs are free again.
			s.send("[" + ping5 + "]")
			s.expect(`[{"jsonrpc":"2.0","id":5,"result":{}}]`)
			s.send("[" + ping6 + "]")
			s.expect(`[{"jsonrpc":"2.0","id":6,"result":{}}]`)

			s.in.Close()
			if err := <-s.served; err != nil {
				t.Fatalf("Serve = %v, want nil", err)
			}
		})
	}
}

// The SDK refuses batches from 2025-06-18 on, but only if its connection still
// learns the negotiated version.
func TestServeStillRefusesBatchesOnNewerProtocol(t *testing.T) {
	s := startBatchSession(t, "2025-11-25")
	s.send(`[{"jsonrpc":"2.0","id":5,"method":"ping"}]`)
	select {
	case err := <-s.served:
		if err == nil || !strings.Contains(err.Error(), "batching is not supported") {
			t.Fatalf("Serve = %v, want batching error", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("session accepted a batch")
	}
}
