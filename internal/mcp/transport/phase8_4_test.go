// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func newRawHTTPServer(t *testing.T, response string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, response)
			}(conn)
		}
	}()
	return "http://" + ln.Addr().String()
}

func TestSSEReaderRejectsMalformedFrames(t *testing.T) {
	t.Parallel()

	r := NewSSEReader(bytes.NewReader([]byte("data: bad\xff\n\n")))
	if _, err := r.ReadMessage(); !errors.Is(err, ErrInvalidSSE) {
		t.Fatalf("expected ErrInvalidSSE for invalid UTF-8, got %v", err)
	}
	r2 := NewSSEReader(bytes.NewReader([]byte("data: a\x00b\n\n")))
	if _, err := r2.ReadMessage(); !errors.Is(err, ErrInvalidSSE) {
		t.Fatalf("expected ErrInvalidSSE for NUL data, got %v", err)
	}
	r3 := NewSSEReader(bytes.NewReader([]byte("event: x\x01y\ndata: ok\n\n")))
	if _, err := r3.ReadMessage(); !errors.Is(err, ErrInvalidSSE) {
		t.Fatalf("expected ErrInvalidSSE for control in event field, got %v", err)
	}

	// BOM continues to be stripped from the first line.
	r4 := NewSSEReader(strings.NewReader("\xEF\xBB\xBFdata: bom\n\n"))
	ev, err := r4.ReadMessage()
	if err != nil || string(ev) != "bom" {
		t.Fatalf("BOM event failed: ev=%q err=%v", ev, err)
	}
}

func TestHTTPClientRejectsAmbiguousUpstreamResponse(t *testing.T) {
	t.Parallel()

	srv := newRawHTTPServer(t, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n{}")
	c := NewHTTPClient(srv, nil)
	if _, err := c.SendMessage(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); err == nil {
		t.Fatal("expected malformed upstream response to be rejected")
	}
}

func FuzzTransportSSEReader(f *testing.F) {
	f.Add([]byte("data: hello\n\n"))
	f.Add([]byte("event: m\r\ndata: a\r\ndata: b\r\n\r\n"))
	f.Add([]byte("data: partial"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			data = data[:8192]
		}
		r := NewSSEReaderWithLimit(bytes.NewReader(data), 1024)
		for range 64 {
			ev, err := r.ReadMessage()
			if err != nil {
				break
			}
			if len(ev) > 1024 {
				t.Fatalf("event exceeded bound: %d", len(ev))
			}
		}
	})
}
