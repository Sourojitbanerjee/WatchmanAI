// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package redact

import "testing"

func BenchmarkRedactURLAndSanitize(b *testing.B) {
	rawURL := "https://alice:supersecret@api.example.com/v1/query?token=tok_12345&q=hello"
	b.Run("URL", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = URL(rawURL)
		}
	})
	rawLog := "user=alice\nstatus=ok\r\naction=fetch\tpath=/v1/items"
	b.Run("SanitizeLogString", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = SanitizeLogString(rawLog)
		}
	})
}
