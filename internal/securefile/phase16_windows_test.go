// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package securefile

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPhase16T14WindowsSecureFileBaseline verifies the Windows secure-open
// baseline (os.OpenRoot) reads a regular file and rejects a directory/FIFO-like
// non-regular target without relying on POSIX permission bits. Real Windows ACL
// and symlink privilege behavior remains a native-runner requirement.
func TestPhase16T14WindowsSecureFileBaseline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	data, err := Read(path, Options{MaxBytes: 1024, RejectSymlink: true})
	if err != nil || string(data) != `{"ok":true}` {
		t.Fatalf("Read regular file: data=%q err=%v", string(data), err)
	}
	if _, err := Read(dir, Options{MaxBytes: 1024, RejectSymlink: true}); err == nil {
		t.Fatal("directory must not be accepted as a regular file")
	}
}
