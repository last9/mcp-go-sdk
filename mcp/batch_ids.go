package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// RejectReusedBatchIDs returns a transport that answers a batch reusing the ID
// of a batched call still awaiting its reply with an invalid request error. The
// upstream SDK ends the session instead.
//
// It applies to [sdkmcp.StdioTransport] and [sdkmcp.IOTransport], and returns
// any other transport unchanged. Serve calls it, so call it directly only on a
// transport that you wrap in your own type before passing it to Serve.
func RejectReusedBatchIDs(transport sdkmcp.Transport) sdkmcp.Transport {
	// Filter bytes rather than wrap the Connection: a wrapped Connection never
	// learns the negotiated protocol version (modelcontextprotocol/go-sdk#1516).
	switch t := transport.(type) {
	case *sdkmcp.StdioTransport:
		return filterBatches(os.Stdin, nopWriteCloser{os.Stdout}, t.MaxLineLength)
	case *sdkmcp.IOTransport:
		return filterBatches(t.Reader, t.Writer, t.MaxLineLength)
	default:
		return transport
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func filterBatches(r io.ReadCloser, w io.WriteCloser, maxLineLength int) sdkmcp.Transport {
	limit := maxLineLength
	if limit == 0 {
		limit = sdkmcp.DefaultMaxLineLength
	}
	out := &batchWriter{WriteCloser: w, unanswered: make(map[jsonrpc.ID]bool)}
	return &sdkmcp.IOTransport{
		Reader:        &batchReader{Closer: r, in: bufio.NewReader(r), out: out, limit: limit, lineStart: true},
		Writer:        out,
		MaxLineLength: maxLineLength,
	}
}

// batchReader withholds rejected batches from the SDK. It buffers only lines
// that start a JSON array, and passes everything else through as it arrives.
type batchReader struct {
	io.Closer
	in        *bufio.Reader
	out       *batchWriter
	limit     int // negative means unlimited
	lineStart bool
	pending   []byte
}

func (r *batchReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.pending) == 0 {
		first, err := r.in.Peek(1)
		if err != nil {
			return 0, err
		}
		if !r.lineStart || first[0] != '[' {
			return r.passThrough(p)
		}
		line, err := r.readLine()
		if err != nil {
			return 0, err
		}
		if reused, ok := r.out.track(line); ok {
			if err := r.out.reject(reused); err != nil {
				return 0, err
			}
			continue
		}
		r.pending = line
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// passThrough copies already buffered bytes, stopping where a batch may start.
func (r *batchReader) passThrough(p []byte) (int, error) {
	buffered, _ := r.in.Peek(min(len(p), r.in.Buffered()))
	n := 0
	for n < len(buffered) && !(r.lineStart && buffered[n] == '[') {
		switch buffered[n] {
		case '\n':
			r.lineStart = true
		case ' ', '\t', '\r':
		default:
			r.lineStart = false
		}
		n++
	}
	return r.in.Read(p[:n])
}

// readLine reads through the next newline. Past limit it returns what it has,
// and the rest of the line passes through for the SDK to refuse.
func (r *batchReader) readLine() ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.in.ReadSlice('\n')
		line = append(line, chunk...)
		switch {
		case err == nil, errors.Is(err, io.EOF):
			return line, nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return nil, err
		case r.limit >= 0 && len(line) > r.limit:
			r.lineStart = false
			return line, nil
		}
	}
}

// batchWriter tracks the IDs of batched calls until their replies are written.
type batchWriter struct {
	io.WriteCloser
	writeMu sync.Mutex

	mu         sync.Mutex
	unanswered map[jsonrpc.ID]bool
}

// track records the calls in batch, unless one reuses an unanswered ID, which
// it returns. A batch the SDK cannot decode is left for the SDK to handle.
func (w *batchWriter) track(batch []byte) (reused jsonrpc.ID, ok bool) {
	var calls []jsonrpc.ID
	for _, msg := range decodeBatch(batch) {
		if req, isRequest := msg.(*jsonrpc.Request); isRequest && req.IsCall() {
			calls = append(calls, req.ID)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, id := range calls {
		if w.unanswered[id] {
			return id, true
		}
	}
	for _, id := range calls {
		w.unanswered[id] = true
	}
	return jsonrpc.ID{}, false
}

// reject answers without an ID, because the reused one names the running call.
func (w *batchWriter) reject(reused jsonrpc.ID) error {
	reply, err := jsonrpc.EncodeMessage(&jsonrpc.Response{Error: &jsonrpc.Error{
		Code:    jsonrpc.CodeInvalidRequest,
		Message: fmt.Sprintf("invalid request: batch rejected: request ID %v already in use", reused.Raw()),
	}})
	if err != nil {
		return err
	}
	_, err = w.Write(append(reply, '\n'))
	return err
}

// Write receives one whole message or batch per call from the SDK.
func (w *batchWriter) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("[")) {
		// Release IDs before writing: the client may reuse one as soon as it
		// sees the reply.
		w.mu.Lock()
		for _, msg := range decodeBatch(p) {
			if resp, ok := msg.(*jsonrpc.Response); ok {
				delete(w.unanswered, resp.ID)
			}
		}
		w.mu.Unlock()
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	return w.WriteCloser.Write(p)
}

// decodeBatch returns the messages in a batch, or nil if any is invalid.
func decodeBatch(data []byte) []jsonrpc.Message {
	var raws []json.RawMessage
	if err := json.Unmarshal(data, &raws); err != nil {
		return nil
	}
	msgs := make([]jsonrpc.Message, 0, len(raws))
	for _, raw := range raws {
		msg, err := jsonrpc.DecodeMessage(raw)
		if err != nil {
			return nil
		}
		msgs = append(msgs, msg)
	}
	return msgs
}
