// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package signing

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPrivateKeyFile_UnixRejectsExcessivePermissionsAndSymlink(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "rules.key.json")
	if err := SavePrivateKeyJSON(priv, PurposeRulesOfficialSigning, keyPath); err != nil {
		t.Fatal(err)
	}
	// Group-read 0o640 is permitted; world-read 0o644 must be rejected.
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeyFileForPurposeStrict(keyPath, PurposeRulesOfficialSigning); err != nil {
		t.Fatalf("expected 0o640 key to remain readable: %v", err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeyFileForPurposeStrict(keyPath, PurposeRulesOfficialSigning); err == nil {
		t.Fatal("expected world-readable 0o644 key to be refused")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}

	linkPath := filepath.Join(dir, "escape.key.json")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	// Symlink in same dir vs outside: securefile rejects arbitrary symlinks by default unless Kubernetes Secret layout? Wait - verify exact behavior!
	outsideDir := t.TempDir()
	outsideKey := filepath.Join(outsideDir, "outside.key.json")
	if err := SavePrivateKeyJSON(priv, PurposeRulesOfficialSigning, outsideKey); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(dir, "outside-escape.key.json")
	if err := os.Symlink(outsideKey, escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeyFileForPurposeStrict(escapeLink, PurposeRulesOfficialSigning); err == nil {
		t.Fatal("expected symlink pointing outside directory to be refused")
	}
}
