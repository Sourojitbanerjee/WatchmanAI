// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestSSEReaderMultiLineAndTruncation(t *testing.T) {
	t.Parallel()

	input := "event: message\nid: 7\ndata: line1\ndata: line2\n\ndata: second\n\n"
	r := NewSSEReader(strings.NewReader(input), 1024)
	ev, err := r.Next()
	if err != nil {
		t.Fatalf("first event: %v", err)
	}
	if ev.Event != "message" || ev.ID != "7" || string(ev.Data) != "line1\nline2" {
		t.Fatalf("unexpected first event: %+v data=%q", ev, ev.Data)
	}
	ev2, err := r.Next()
	if err != nil || string(ev2.Data) != "second" {
		t.Fatalf("unexpected second event: %+v err=%v", ev2, err)
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}

	// Mid-event EOF must fail closed.
	trunc := NewSSEReader(strings.NewReader("data: partial\n"), 1024)
	if _, err := trunc.Next(); !errors.Is(err, ErrIncompleteSSE) {
		t.Fatalf("expected ErrIncompleteSSE, got %v", err)
	}

	// Oversized events are rejected explicitly.
	over := NewSSEReader(strings.NewReader("data: "+strings.Repeat("a", 64)+"\n\n"), 32)
	if _, err := over.Next(); !errors.Is(err, ErrEventTooLarge) {
		t.Fatalf("expected ErrEventTooLarge, got %v", err)
	}
}

func TestRollingWindowAndFormatEvent(t *testing.T) {
	t.Parallel()

	w := NewRollingWindow(8)
	if got := string(w.Add([]byte("abcdef"))); got != "abcdef" {
		t.Fatalf("unexpected first add: %q", got)
	}
	if got := string(w.Add([]byte("ghij"))); got != "abcdefghij" {
		t.Fatalf("expected combined inspection view abcdefghij, got %q", got)
	}
	if w.TailLen() != 8 {
		t.Fatalf("expected tail length 8, got %d", w.TailLen())
	}

	var buf bytes.Buffer
	if err := FormatEvent(&buf, SSEEvent{Event: "x", ID: "1", Data: []byte("a\nb")}); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "event: x\nid: 1\ndata: a\ndata: b\n\n" {
		t.Fatalf("unexpected formatted event: %q", buf.String())
	}
}

func FuzzSSEReader(f *testing.F) {
	f.Add([]byte("event: x\ndata: hello\ndata: world\n\n"))
	f.Add([]byte("data: partial"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			data = data[:8192]
		}
		r := NewSSEReader(bytes.NewReader(data), 1024)
		for range 64 {
			ev, err := r.Next()
			if err != nil {
				break
			}
			if len(ev.Data) > 1024 {
				t.Fatalf("event data exceeded bound: %d", len(ev.Data))
			}
		}
	})
}
