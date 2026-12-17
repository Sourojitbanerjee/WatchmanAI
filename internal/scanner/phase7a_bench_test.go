// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

func BenchmarkScanContentEntropyStructured(b *testing.B) {
	payload := `{"note":"benign telemetry batch","token":"Zq7Lm2Xp9Rt4Vw8Yb1Nc6Hk3Df5Gs0Jd","id":"123e4567-e89b-12d3-a456-426614174000","items":[` + strings.Repeat(`{"status":"ok","value":42},`, 50) + `{}]}`
	b.ReportAllocs()
	for b.Loop() {
		_ = ScanContentEntropy(payload, 32, 4.5)
	}
}
