// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"testing"
)

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func FuzzContentEntropy(f *testing.F) {
	f.Add(`{"secret":"AbCdEfGh1234567890IjKlMnOpQrStUv"}`)
	f.Add(`123e4567-e89b-12d3-a456-426614174000`)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			s = s[:4096]
		}
		for _, h := range ScanContentEntropy(s, 24, 4.0) {
			if h.Position < 0 || h.Length <= 0 || h.Position+h.Length > len(s) {
				t.Fatalf("invalid entropy hit bounds: %+v len=%d", h, len(s))
			}
		}
	})
}
