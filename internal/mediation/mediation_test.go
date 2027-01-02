// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mediation

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestMediationEnvelopeSignParseVerify(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env := New("POST", "allow", "agent-prod", "abcdef0123456789", "rcpt-01", 1, time.Unix(1800000000, 0).UTC())
	if err := env.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	hdr := env.FormatHeader()
	parsed, err := ParseHeader(hdr)
	if err != nil {
		t.Fatalf("ParseHeader(%q): %v", hdr, err)
	}
	if parsed.Hop != 1 || parsed.Action != "post" || parsed.Verdict != "allow" || parsed.Actor != "agent-prod" {
		t.Fatalf("unexpected parsed fields: %+v", parsed)
	}
	if _, err := parsed.Verify([]ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Tampering invalidates Ed25519 signature immediately.
	parsed.Verdict = "block"
	if _, err := parsed.Verify([]ed25519.PublicKey{pub}); err == nil {
		t.Fatalf("expected tampered envelope to fail verification")
	}
	// Reject duplicate keys.
	if _, err := ParseHeader(hdr + ", v=1"); err == nil {
		t.Fatalf("expected duplicate key rejection")
	}
}
