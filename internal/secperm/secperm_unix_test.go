// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package secperm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTooPermissive(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		perm       os.FileMode
		disallowed os.FileMode
		want       bool
	}{
		{"strict 0600 vs 0077", 0o600, 0o077, false},
		{"group read 0640 vs 0037", 0o640, 0o037, false},
		{"group read 0640 vs 0077", 0o640, 0o077, true},
		{"world read 0644 vs 0022", 0o644, 0o022, false},
		{"world write 0666 vs 0022", 0o666, 0o022, true},
		{"group write 0660 vs 0022", 0o660, 0o022, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := TooPermissive(tc.perm, tc.disallowed); got != tc.want {
				t.Fatalf("TooPermissive(%04o, %04o) = %v, want %v", tc.perm, tc.disallowed, got, tc.want)
			}
		})
	}
}

func TestOwnedGroupWritableAllowed(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if err := OwnedGroupWritableAllowed(info); err != nil {
		t.Fatalf("0600 should be allowed: %v", err)
	}

	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatalf("chmod 0660: %v", err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatalf("stat 0660: %v", err)
	}
	if err := OwnedGroupWritableAllowed(info); err != nil {
		t.Fatalf("0660 owned by process/group should be allowed: %v", err)
	}

	if err := os.Chmod(path, 0o670); err != nil {
		t.Fatalf("chmod 0670: %v", err)
	}
	info, _ = os.Stat(path)
	if err := OwnedGroupWritableAllowed(info); err == nil {
		t.Fatal("0670 group-exec should be rejected")
	}

	if err := os.Chmod(path, 0o604); err != nil {
		t.Fatalf("chmod 0604: %v", err)
	}
	info, _ = os.Stat(path)
	if err := OwnedGroupWritableAllowed(info); err == nil {
		t.Fatal("0604 world-readable should be rejected")
	}
}
