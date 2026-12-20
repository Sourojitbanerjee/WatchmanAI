// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"bytes"
	"testing"
)

func BenchmarkRollingWindowAdd(b *testing.B) {
	w := NewRollingWindow(512)
	chunk := bytes.Repeat([]byte("a"), 256)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := w.Add(chunk)
		if len(out) == 0 {
			b.Fatal("empty")
		}
	}
}
