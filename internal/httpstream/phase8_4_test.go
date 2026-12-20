// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestSSEReaderRejectsMalformedInput(t *testing.T) {
	t.Parallel()

	// Invalid UTF-8 in event data must fail closed, not be forwarded.
	r := NewSSEReader(bytes.NewReader([]byte("data: ok\xff\xfe\n\n")), 1024)
	if _, err := r.Next(); !errors.Is(err, ErrInvalidSSE) {
		t.Fatalf("expected ErrInvalidSSE for invalid UTF-8, got %v", err)
	}

	// NUL bytes can truncate data in downstream C consumers: reject.
	r2 := NewSSEReader(bytes.NewReader([]byte("data: a\x00b\n\n")), 1024)
	if _, err := r2.Next(); !errors.Is(err, ErrInvalidSSE) {
		t.Fatalf("expected ErrInvalidSSE for NUL data, got %v", err)
	}

	// Control characters in event type could confuse downstream framing.
	r3 := NewSSEReader(bytes.NewReader([]byte("event: a\x01b\ndata: x\n\n")), 1024)
	if _, err := r3.Next(); !errors.Is(err, ErrInvalidSSE) {
		t.Fatalf("expected ErrInvalidSSE for control in event field, got %v", err)
	}
}

func TestSSEReaderStripsLeadingBOMConsistently(t *testing.T) {
	t.Parallel()
	r := NewSSEReader(strings.NewReader("\xEF\xBB\xBFdata: bom-event\n\n"), 1024)
	ev, err := r.Next()
	if err != nil {
		t.Fatalf("BOM-prefixed event rejected: %v", err)
	}
	if string(ev.Data) != "bom-event" {
		t.Fatalf("BOM was not stripped from field name: data=%q", ev.Data)
	}
}

func TestFormatEventRejectsInjection(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := FormatEvent(&buf, SSEEvent{Event: "x\r\ndata: injected", Data: []byte("ok")}); err == nil {
		t.Fatal("expected event-type injection to be rejected")
	}
	if err := FormatEvent(&buf, SSEEvent{ID: "1\nid: 2", Data: []byte("ok")}); err == nil {
		t.Fatal("expected id injection to be rejected")
	}
	if err := FormatEvent(&buf, SSEEvent{Data: []byte("a\x00b")}); err == nil {
		t.Fatal("expected NUL data to be rejected")
	}
	// CR inside data is normalized to separate data lines, never a raw control.
	buf.Reset()
	if err := FormatEvent(&buf, SSEEvent{Data: []byte("a\rb")}); err != nil {
		t.Fatalf("CR normalization failed: %v", err)
	}
	if strings.Contains(buf.String(), "\r") {
		t.Fatalf("formatted event retained raw CR: %q", buf.String())
	}
}

func TestRollingWindowBoundedAcrossChunks(t *testing.T) {
	t.Parallel()
	w := NewRollingWindow(16)
	first := w.Add([]byte("prefix-"))
	second := w.Add([]byte("secret-tail-gap"))
	if !strings.Contains(string(first), "prefix-") || !strings.Contains(string(second), "secret") {
		t.Fatalf("rolling window lost context: first=%q second=%q", first, second)
	}
	for i := 0; i < 100; i++ {
		_ = w.Add([]byte("0123456789abcdef"))
		if w.TailLen() > 16 {
			t.Fatalf("rolling window grew beyond bound: %d", w.TailLen())
		}
	}
}
