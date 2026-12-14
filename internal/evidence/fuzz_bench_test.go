// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence_test

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func FuzzVerifyBytes(f *testing.F) {
	pub, priv, err := signing.GenerateKeyPair()
	if err == nil {
		if r, bErr := receipt.Build(f.Context(), receipt.BuildInput{
			AgentID:            "fuzz-ev",
			Transport:          "fetch",
			RequestedOperation: "GET",
			Target:             "https://example.com",
			Verdict:            decision.VerdictAllow,
		}); bErr == nil {
			_ = receipt.Sign(&r, priv)
			if e, eErr := flightrecorder.NewEntry(1, flightrecorder.GenesisEntryHash, r); eErr == nil {
				if line, lErr := e.MarshalJSONLine(); lErr == nil {
					f.Add(line)
				}
			}
			if rb, cErr := r.CanonicalBytes(); cErr == nil {
				f.Add(rb)
			}
		}
	}
	f.Add([]byte("{}\n"))
	f.Add([]byte("corrupt"))

	f.Fuzz(func(t *testing.T, data []byte) {
		res := evidence.VerifyBytes("fuzz", data, evidence.VerifyOptions{
			TrustedPublicKeys: []ed25519.PublicKey{pub},
		})
		switch res.Status {
		case evidence.StatusValid, evidence.StatusInvalid, evidence.StatusIncomplete, evidence.StatusUntrusted, evidence.StatusUnsupported:
		default:
			t.Fatalf("unexpected verification status %q", res.Status)
		}
	})
}

func BenchmarkEvidenceVerify500Signed(b *testing.B) {
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	dir := filepath.Join(b.TempDir(), "bench-ev")
	rec, err := flightrecorder.Open(flightrecorder.Config{
		Dir:               dir,
		SigningKey:        priv,
		MaxEntriesPerFile: 250,
		FsyncPolicy:       flightrecorder.FsyncNone,
	})
	if err != nil {
		b.Fatal(err)
	}
	for range 500 {
		if _, err := rec.RecordInput(b.Context(), receipt.BuildInput{
			AgentID:            "bench",
			SessionID:          "sess-1234567890",
			Transport:          "mcp_stdio",
			RequestedOperation: "tools/call",
			Target:             "echo",
			Verdict:            decision.VerdictAllow,
		}); err != nil {
			b.Fatal(err)
		}
	}
	_ = rec.Close()

	opts := evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}}
	b.ReportAllocs()
	for b.Loop() {
		res, err := evidence.VerifyPath(dir, opts)
		if err != nil || res.Status != evidence.StatusValid {
			b.Fatalf("expected VALID, got res=%+v err=%v", res, err)
		}
	}
}
