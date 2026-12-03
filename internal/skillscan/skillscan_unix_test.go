// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package skillscan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScan_UnixRefusesSymlinkReferencedScriptAndLockWrite(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside.sh")
	if err := os.WriteFile(outside, []byte("echo secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	skillDir := filepath.Join(dir, "symlink-skill")
	if err := os.MkdirAll(filepath.Join(skillDir, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("Run ./scripts/evil.sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(skillDir, "scripts", "evil.sh")); err != nil {
		t.Fatal(err)
	}

	lockPath := filepath.Join(dir, "watchman-skill-lock.yaml")
	res, err := Scan(Options{Paths: []string{skillDir}, LockFile: lockPath, Baseline: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.LockRefused {
		t.Fatalf("expected LockRefused=true when referenced script is uninspectable symlink")
	}
	if _, statErr := os.Stat(lockPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected refused lock file not to be written at %s", lockPath)
	}
	var sawUninspectable bool
	for _, f := range res.Findings {
		if f.Kind == FindingUninspectable {
			sawUninspectable = true
		}
	}
	if !sawUninspectable {
		t.Fatalf("expected %s finding, got %+v", FindingUninspectable, res.Findings)
	}
}
