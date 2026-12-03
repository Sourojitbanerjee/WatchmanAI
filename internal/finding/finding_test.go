// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"strings"
	"testing"
)

func TestDeterministicIDAndRedactValue(t *testing.T) {
	t.Parallel()

	id1 := DeterministicID("url", "ssrf", "169.254.169.254")
	id2 := DeterministicID("url", "ssrf", "169.254.169.254")
	id3 := DeterministicID("url", "ssrf", "10.0.0.1")
	if len(id1) != 16 {
		t.Fatalf("DeterministicID length = %d, want 16", len(id1))
	}
	if id1 != id2 {
		t.Fatalf("DeterministicID not deterministic: %q != %q", id1, id2)
	}
	if id1 == id3 {
		t.Fatalf("DeterministicID collided for distinct inputs: %q", id1)
	}

	if got := RedactValue("   "); got != "" {
		t.Fatalf("RedactValue(blank) = %q, want empty", got)
	}
	if got := RedactValue("short"); got != "[REDACTED]" {
		t.Fatalf("RedactValue(short) = %q, want [REDACTED]", got)
	}
	secret := "sk-ant-api03-1234567890abcdef"
	redacted := RedactValue(secret)
	if !strings.HasSuffix(redacted, "...[REDACTED]") {
		t.Fatalf("RedactValue(secret) = %q, want prefix...[REDACTED]", redacted)
	}
	if strings.Contains(redacted, "1234567890") {
		t.Fatalf("RedactValue leaked secret suffix: %q", redacted)
	}
}
