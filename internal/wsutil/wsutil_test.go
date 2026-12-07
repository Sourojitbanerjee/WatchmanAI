// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package wsutil

import (
	"testing"

	"github.com/gobwas/ws"
)

func TestFragmentReassemblyAndLimits(t *testing.T) {
	t.Parallel()

	fs := FragmentState{MaxBytes: 16}

	// Unexpected continuation without active frame fails cleanly.
	if _, _, code, _ := fs.Process(ws.Header{Fin: true, OpCode: ws.OpContinuation}, []byte("abc")); code != ws.StatusProtocolError {
		t.Fatalf("expected StatusProtocolError for stray continuation, got %d", code)
	}

	// Multi-fragment message succeeds inside bound.
	if complete, _, code, _ := fs.Process(ws.Header{Fin: false, OpCode: ws.OpText, Length: 5}, []byte("hello")); complete || code != 0 {
		t.Fatalf("unexpected fragment start: complete=%v code=%d", complete, code)
	}
	// Starting a new data frame mid-fragment fails protocol check.
	if _, _, code, _ := fs.Process(ws.Header{Fin: true, OpCode: ws.OpText, Length: 2}, []byte("hi")); code != ws.StatusProtocolError {
		t.Fatalf("expected protocol error for nested data frame, got %d", code)
	}

	fs.Reset()
	_, _, _, _ = fs.Process(ws.Header{Fin: false, OpCode: ws.OpText, Length: 6}, []byte("watch "))
	complete, msg, code, _ := fs.Process(ws.Header{Fin: true, OpCode: ws.OpContinuation, Length: 3}, []byte("man"))
	if !complete || code != 0 || string(msg) != "watch man" {
		t.Fatalf("expected completed reassembly 'watch man', got complete=%v code=%d msg=%q", complete, code, msg)
	}

	// Oversized continuation triggers StatusMessageTooBig.
	_, _, _, _ = fs.Process(ws.Header{Fin: false, OpCode: ws.OpText, Length: 10}, []byte("0123456789"))
	if _, _, code, _ := fs.Process(ws.Header{Fin: true, OpCode: ws.OpContinuation, Length: 10}, []byte("0123456789")); code != ws.StatusMessageTooBig {
		t.Fatalf("expected StatusMessageTooBig, got %d", code)
	}
}

func TestSanitizeCloseReasonUTF8AndLength(t *testing.T) {
	t.Parallel()

	long := make([]byte, 140)
	for i := range long {
		long[i] = 'a'
	}
	san := SanitizeCloseReason(string(long))
	if len(san) != 123 {
		t.Fatalf("len(san) = %d, want 123", len(san))
	}
}
