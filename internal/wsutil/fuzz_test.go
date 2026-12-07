// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package wsutil

import (
	"testing"

	"github.com/gobwas/ws"
)

func FuzzFragmentProcess(f *testing.F) {
	f.Add(true, byte(ws.OpText), []byte("hello watchman"))
	f.Add(false, byte(ws.OpContinuation), []byte{0xff, 0x00, 0x10})

	f.Fuzz(func(t *testing.T, fin bool, opcode byte, payload []byte) {
		fs := FragmentState{MaxBytes: 1024}
		hdr := ws.Header{
			Fin:    fin,
			OpCode: ws.OpCode(opcode & 0x0f),
			Length: int64(len(payload)),
		}
		_, _, _, _ = fs.Process(hdr, payload)
		_ = SanitizeCloseReason(string(payload))
	})
}
