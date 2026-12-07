// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestStdioReaderLimitAndSSEReader(t *testing.T) {
	t.Parallel()

	r := NewStdioReaderWithLimit(strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1}\n"+strings.Repeat("x", 100)+"\n"), 32)
	msg, err := r.ReadMessage()
	if err != nil || string(msg) != `{"jsonrpc":"2.0","id":1}` {
		t.Fatalf("first message failed: msg=%q err=%v", msg, err)
	}
	if _, err := r.ReadMessage(); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge for oversized line, got %v", err)
	}

	// SSE reader handles BOM + CRLF + multi-line data and catches incomplete trailing event.
	sseStream := "\xEF\xBB\xBFid: 7\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\", \r\ndata: \"id\":1}\r\n\r\n"
	sr := NewSSEReader(strings.NewReader(sseStream))
	ev, err := sr.ReadMessage()
	if err != nil || sr.LastEventID() != "7" || sr.LastEventType() != "message" || !strings.Contains(string(ev), `"id":1`) {
		t.Fatalf("SSE read failed: ev=%q id=%q err=%v", ev, sr.LastEventID(), err)
	}
	if _, err := sr.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}

	// Trailing incomplete SSE event without blank terminator fails closed.
	incompleteSSE := NewSSEReader(strings.NewReader("data: {\"partial\":"))
	if _, err := incompleteSSE.ReadMessage(); !errors.Is(err, ErrIncompleteResponse) {
		t.Fatalf("expected ErrIncompleteResponse, got %v", err)
	}
}

func TestHTTPClientSessionAndCompressedRejection(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Reject-Compression") == "1" {
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("compressed-bytes"))
			return
		}
		w.Header().Set("Mcp-Session-Id", "sess-srv-42")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer srv.Close()

	c := NewHTTPClient(srv.URL, nil)
	mr, err := c.SendMessage(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if c.SessionID() != "sess-srv-42" {
		t.Fatalf("SessionID = %q, want sess-srv-42", c.SessionID())
	}
	msg, err := mr.ReadMessage()
	if err != nil || !strings.Contains(string(msg), `"ok":true`) {
		t.Fatalf("ReadMessage: msg=%q err=%v", msg, err)
	}

	cComp := NewHTTPClient(srv.URL, http.Header{"X-Reject-Compression": {"1"}})
	if _, err := cComp.SendMessage(t.Context(), []byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)); !errors.Is(err, ErrCompressedResponse) {
		t.Fatalf("expected ErrCompressedResponse on br payload, got %v", err)
	}
}

func TestTimeoutReader(t *testing.T) {
	t.Parallel()

	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	tr := NewTimeoutReader(NewStdioReader(pr), 25*time.Millisecond)
	if _, err := tr.ReadMessage(); !errors.Is(err, ErrResponseTimeout) {
		t.Fatalf("expected ErrResponseTimeout, got %v", err)
	}
	_ = tr.Close()
}
