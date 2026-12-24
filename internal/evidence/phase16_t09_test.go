// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package evidence_test

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

// TestPhase16T09EvidenceVerifySymlinkSwapRace swaps a receipt path between the
// real receipt and a symlink to a different receipt during repeated VerifyPath
// calls. Verification must never authenticate the decoy receipt via the symlink.
func TestPhase16T09EvidenceVerifySymlinkSwapRace(t *testing.T) {
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "evidence")
	entries := buildSignedChain(t, dir, priv)
	// Real standalone receipt has one event; use the last chain entry as decoy
	// with a different request ID so a leaked decoy is distinguishable.
	realBytes, err := entries[0].Receipt.CanonicalBytes()
	if err != nil {
		t.Fatalf("Real CanonicalBytes: %v", err)
	}
	decoyBytes, err := entries[len(entries)-1].Receipt.CanonicalBytes()
	if err != nil {
		t.Fatalf("Decoy CanonicalBytes: %v", err)
	}
	realPath := filepath.Join(t.TempDir(), "receipt.json")
	decoyPath := filepath.Join(t.TempDir(), "decoy.json")
	if err := os.WriteFile(realPath, realBytes, 0o600); err != nil {
		t.Fatalf("write real: %v", err)
	}
	if err := os.WriteFile(decoyPath, decoyBytes, 0o600); err != nil {
		t.Fatalf("write decoy: %v", err)
	}

	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			_ = os.Remove(realPath)
			_ = os.Symlink(decoyPath, realPath)
			_ = os.Remove(realPath)
			_ = os.WriteFile(realPath, realBytes, 0o600)
		}
		_ = os.Remove(realPath)
		_ = os.WriteFile(realPath, realBytes, 0o600)
	}()

	valid := 0
	for i := 0; i < 300; i++ {
		res, _ := evidence.VerifyPath(realPath, evidence.VerifyOptions{TrustedPublicKeys: []ed25519.PublicKey{pub}})
		if res.Status == evidence.StatusValid && len(res.Events) > 0 {
			got, cerr := res.Events[0].Receipt.CanonicalBytes()
			if cerr == nil && bytes.Equal(got, decoyBytes) {
				t.Fatal("symlink swap race caused verifier to authenticate decoy receipt")
			}
			valid++
		}
	}
	stop.Store(true)
	<-done
	if valid == 0 {
		t.Fatal("race harness never observed a successful safe verification; test is not exercising reads")
	}
}
