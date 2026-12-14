// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package receipt_test

import (
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func FuzzReceiptDecodeAndVerify(f *testing.F) {
	pub, priv, err := signing.GenerateKeyPair()
	if err == nil {
		if r, bErr := receipt.Build(f.Context(), receipt.BuildInput{
			AgentID:            "fuzz-agent",
			SessionID:          "sess-1234567890",
			Transport:          "mcp_stdio",
			RequestedOperation: "tools/call",
			Target:             "echo",
			Verdict:            decision.VerdictAllow,
		}); bErr == nil {
			_ = receipt.Sign(&r, priv)
			if raw, cErr := r.CanonicalBytes(); cErr == nil {
				f.Add(raw)
			}
		}
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema_version":1,"verdict":"ALLOW","Verdict":"BLOCK"}`))
	f.Add([]byte("not-json"))

	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := receipt.DecodeStrict(data)
		if err != nil {
			return
		}
		if err := r.ValidateStructure(); err != nil {
			t.Fatalf("decoded receipt failed ValidateStructure: %v", err)
		}
		b, err := r.CanonicalBytes()
		if err != nil {
			t.Fatalf("CanonicalBytes failed on valid receipt: %v", err)
		}
		r2, err := receipt.DecodeStrict(b)
		if err != nil {
			t.Fatalf("round-trip DecodeStrict failed: %v", err)
		}
		if r2.ReceiptHash != r.ReceiptHash {
			t.Fatalf("non-deterministic receipt hash after round-trip")
		}
		if r2.IsSigned() {
			_ = receipt.VerifySignature(r2, pub)
		}
	})
}
