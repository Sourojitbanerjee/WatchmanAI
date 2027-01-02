// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func TestCanonicalizeJCSAndDSSEEnvelope(t *testing.T) {
	raw := []byte("{\n  \"b\": 2,\n  \"a\": [true, null, \"hello\"],\n  \"c\": \"<ok>\"\n}")
	got, err := CanonicalizeJCS(raw)
	if err != nil {
		t.Fatalf("CanonicalizeJCS: %v", err)
	}
	want := `{"a":[true,null,"hello"],"b":2,"c":"<ok>"}`
	if string(got) != want {
		t.Fatalf("JCS got %s, want %s", string(got), want)
	}

	r, err := receipt.Build(context.Background(), receipt.BuildInput{
		EventID:            "evt-test-1",
		Timestamp:          time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
		Transport:          "mcp_stdio",
		RequestedOperation: "tools/call:search",
		Target:             "search",
		Verdict:            decision.VerdictAllow,
		Outcome:            receipt.OutcomeAllowed,
	})
	if err != nil {
		t.Fatalf("receipt.Build: %v", err)
	}

	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	env, err := WrapReceiptDSSE(r, priv)
	if err != nil {
		t.Fatalf("WrapReceiptDSSE: %v", err)
	}

	stmt, keyID, err := VerifyDSSEEnvelope(env, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatalf("VerifyDSSEEnvelope: %v", err)
	}
	wantFP, err := signing.Fingerprint(pub)
	if err != nil || keyID != wantFP {
		t.Fatalf("keyID mismatch: got %s want %s (err=%v)", keyID, wantFP, err)
	}
	if stmt.Predicate.ReceiptID != r.ReceiptID {
		t.Fatalf("predicate receipt_id mismatch")
	}

	// Untrusted key rejected.
	otherPub, _, _ := signing.GenerateKeyPair()
	if _, _, err := VerifyDSSEEnvelope(env, []ed25519.PublicKey{otherPub}); err == nil {
		t.Fatal("expected failure with untrusted public key")
	}

	// Tampered payload rejected.
	bad := env
	rawBytes, _ := base64.StdEncoding.DecodeString(env.Payload)
	bad.Payload = base64.StdEncoding.EncodeToString(append(rawBytes, ' '))
	if _, _, err := VerifyDSSEEnvelope(bad, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("expected failure with tampered/non-canonical payload")
	}
}
