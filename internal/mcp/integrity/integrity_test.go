// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package integrity

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func TestGenerateVerifySignAndTamperRejection(t *testing.T) {
	dir := t.TempDir()
	srvDir := filepath.Join(dir, "server")
	if err := os.MkdirAll(srvDir, 0o700); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(srvDir, "index.js")
	if err := os.WriteFile(scriptPath, []byte("console.log('ok')\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := Generate(srvDir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(m.Files) != 1 {
		t.Fatalf("got %d files, want 1", len(m.Files))
	}

	manifestPath := filepath.Join(dir, "manifest.json")
	if err := Save(m, manifestPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sigPath := manifestPath + ".sig"
	if err := Sign(manifestPath, sigPath, priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := VerifySignature(manifestPath, sigPath, pub); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}

	if res := Verify(m, srvDir); !res.OK {
		t.Fatalf("expected clean verify, got %+v", res)
	}

	// Modify file -> drift detected.
	if err := os.WriteFile(scriptPath, []byte("console.log('evil')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := Verify(m, srvDir); res.OK || len(res.Modified) != 1 {
		t.Fatalf("expected modified detection, got %+v", res)
	}

	// Add unexpected file -> detected.
	if err := os.WriteFile(filepath.Join(srvDir, "dropper.sh"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := Verify(m, srvDir); res.OK || len(res.Added) != 1 {
		t.Fatalf("expected added detection, got %+v", res)
	}

	// Tamper manifest bytes -> signature verification rejects.
	raw, _ := os.ReadFile(manifestPath)
	raw = append(raw, ' ')
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySignature(manifestPath, sigPath, pub); err == nil {
		t.Fatal("expected signature verification failure on tampered manifest")
	}

	// Symlink root refused fail-closed.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(srvDir, link); err == nil {
		if _, err := Generate(link); err == nil {
			t.Fatal("expected symlink refusal")
		}
	}
}
