// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"io"
	"strings"
	"testing"
)

func BenchmarkSSEReaderStreaming(b *testing.B) {
	stream := strings.Repeat("event: token\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hello world\"}}\n\n", 100)
	b.ReportAllocs()
	b.SetBytes(int64(len(stream)))
	for b.Loop() {
		r := NewSSEReader(strings.NewReader(stream), 1024)
		for {
			if _, err := r.Next(); err != nil {
				if err != io.EOF {
					b.Fatal(err)
				}
				break
			}
		}
	}
}
