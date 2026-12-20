// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package wsutil

import (
	"testing"

	"github.com/gobwas/ws"
)

func TestValidateFrameHeaderRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		hdr        ws.Header
		fromClient bool
		wantErr    bool
	}{
		{"reserved data opcode", ws.Header{Fin: true, OpCode: ws.OpCode(0x3), Masked: true}, true, true},
		{"reserved control opcode", ws.Header{Fin: true, OpCode: ws.OpCode(0xB)}, false, true},
		{"fragmented ping", ws.Header{Fin: false, OpCode: ws.OpPing, Length: 1}, false, true},
		{"oversized ping", ws.Header{Fin: true, OpCode: ws.OpPing, Length: 126}, false, true},
		{"negative length", ws.Header{Fin: true, OpCode: ws.OpText, Length: -1}, false, true},
		{"unmasked client frame", ws.Header{Fin: true, OpCode: ws.OpText, Length: 1}, true, true},
		{"masked server frame", ws.Header{Fin: true, OpCode: ws.OpText, Length: 1, Masked: true}, false, true},
		{"valid client text", ws.Header{Fin: true, OpCode: ws.OpText, Length: 1, Masked: true}, true, false},
		{"valid server text", ws.Header{Fin: true, OpCode: ws.OpText, Length: 1}, false, false},
		{"valid ping", ws.Header{Fin: true, OpCode: ws.OpPing, Length: 0}, false, false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, _ := ValidateFrameHeader(tc.hdr, tc.fromClient, 1024)
			if (code != 0) != tc.wantErr {
				t.Fatalf("ValidateFrameHeader code=%v wantErr=%v", code, tc.wantErr)
			}
		})
	}
}

func TestValidateClosePayloadRules(t *testing.T) {
	t.Parallel()
	if _, reason := ValidateClosePayload(nil); reason != "" {
		t.Fatalf("empty close payload rejected: %s", reason)
	}
	if _, reason := ValidateClosePayload([]byte{0x03}); reason == "" {
		t.Fatal("1-byte close payload must be rejected")
	}
	// 1005 (no status) and 1006 (abnormal) are forbidden in wire close frames.
	if _, reason := ValidateClosePayload([]byte{0x03, 0xed}); reason == "" {
		t.Fatal("forbidden close code 1005 must be rejected")
	}
	if _, reason := ValidateClosePayload([]byte{0x03, 0xee}); reason == "" {
		t.Fatal("forbidden close code 1006 must be rejected")
	}
	if _, reason := ValidateClosePayload([]byte{0x00, 0x01}); reason == "" {
		t.Fatal("invalid close code 1 must be rejected")
	}
	if _, reason := ValidateClosePayload(append([]byte{0x03, 0xe8}, 0xff)); reason == "" {
		t.Fatal("invalid UTF-8 close reason must be rejected")
	}
	if code, reason := ValidateClosePayload(append([]byte{0x03, 0xe8}, []byte("bye")...)); code != 0 || reason != "" {
		t.Fatalf("valid close payload rejected: code=%v reason=%s", code, reason)
	}
}

func FuzzValidateFrameHeader(f *testing.F) {
	f.Add(true, byte(ws.OpText), int64(5), true, true)
	f.Add(false, byte(ws.OpContinuation), int64(-1), true, false)
	f.Fuzz(func(t *testing.T, fin bool, opcode byte, length int64, masked, fromClient bool) {
		hdr := ws.Header{Fin: fin, OpCode: ws.OpCode(opcode & 0x0f), Length: length, Masked: masked}
		code, _ := ValidateFrameHeader(hdr, fromClient, 1024)
		if code == 0 {
			if length < 0 {
				t.Fatal("accepted negative length")
			}
			if hdr.OpCode.IsControl() && (!fin || length > MaxControlPayload) {
				t.Fatal("accepted invalid control frame")
			}
			if fromClient != masked {
				t.Fatal("accepted wrong masking role")
			}
		}
		_, _ = ValidateClosePayload([]byte{byte(length), byte(length >> 8)})
	})
}

func TestFragmentStateRejectsInvalidSequences(t *testing.T) {
	t.Parallel()
	f := FragmentState{MaxBytes: 64}
	if _, _, code, _ := f.Process(ws.Header{Fin: true, OpCode: ws.OpContinuation, Length: 1}, []byte("x")); code == 0 {
		t.Fatal("continuation without active fragment must be rejected")
	}
	if _, _, code, _ := f.Process(ws.Header{Fin: true, OpCode: ws.OpCode(0x4), Length: 1}, []byte("x")); code == 0 {
		t.Fatal("reserved opcode must be rejected")
	}
	if _, _, code, _ := f.Process(ws.Header{Fin: false, OpCode: ws.OpText, Length: 2}, []byte("ab")); code != 0 {
		t.Fatalf("valid fragment start rejected: %v", code)
	}
	if _, _, code, _ := f.Process(ws.Header{Fin: true, OpCode: ws.OpText, Length: 1}, []byte("x")); code == 0 {
		t.Fatal("new data frame during fragmentation must be rejected")
	}
	complete, msg, code, _ := f.Process(ws.Header{Fin: true, OpCode: ws.OpContinuation, Length: 2}, []byte("cd"))
	if code != 0 || !complete || string(msg) != "abcd" {
		t.Fatalf("valid continuation failed: complete=%v msg=%q code=%v", complete, msg, code)
	}
}
