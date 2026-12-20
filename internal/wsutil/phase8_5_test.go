// Copyright 2026 Sourojitbanerjee
// SPDX-License-Identifier: Apache-2.0

package wsutil

import (
	"testing"

	"github.com/gobwas/ws"
)

func TestFragmentStateZeroByteContinuationFloodBounded(t *testing.T) {
	f := FragmentState{MaxBytes: 1024, MaxFragments: 8}
	complete, _, code, _ := f.Process(ws.Header{OpCode: ws.OpText, Fin: false, Length: 1}, []byte("a"))
	if complete || code != 0 {
		t.Fatalf("unexpected initial fragment result: complete=%v code=%v", complete, code)
	}
	for i := 0; i < 7; i++ {
		complete, _, code, _ = f.Process(ws.Header{OpCode: ws.OpContinuation, Fin: false, Length: 0}, nil)
		if complete || code != 0 {
			t.Fatalf("unexpected fragment %d result: complete=%v code=%v", i, complete, code)
		}
	}
	// 9th fragment exceeds MaxFragments=8 and must fail closed.
	_, _, code, reason := f.Process(ws.Header{OpCode: ws.OpContinuation, Fin: false, Length: 0}, nil)
	if code != ws.StatusMessageTooBig {
		t.Fatalf("expected StatusMessageTooBig on fragment flood, got code=%v reason=%q", code, reason)
	}
}

func TestFragmentStateResetReleasesLargeBuffer(t *testing.T) {
	f := FragmentState{MaxBytes: 256 * 1024}
	big := make([]byte, 128*1024)
	_, _, code, _ := f.Process(ws.Header{OpCode: ws.OpText, Fin: false, Length: int64(len(big))}, big)
	if code != 0 {
		t.Fatalf("unexpected error: %v", code)
	}
	if f.buf.Cap() <= 64*1024 {
		t.Fatalf("expected buffer cap > 64KiB, got %d", f.buf.Cap())
	}
	f.Reset()
	if f.buf.Cap() > 64*1024 {
		t.Fatalf("expected oversized buffer to be released on Reset, cap=%d", f.buf.Cap())
	}
}
