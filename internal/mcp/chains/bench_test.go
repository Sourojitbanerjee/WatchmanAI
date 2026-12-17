// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package chains

import (
	"strings"
	"testing"
)

func BenchmarkTaintCandidateTokens(b *testing.B) {
	b.ReportAllocs()
	input := `{"content":[{"type":"text","text":"token=Ab3xY9zAb3xY9zQ7w path=/tmp/report-2026.json"}]}` + strings.Repeat(" plain-text ", 40)
	b.SetBytes(int64(len(input)))
	for b.Loop() {
		_ = taintCandidateTokens(input)
	}
}
