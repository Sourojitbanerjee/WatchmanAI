// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadBundleFile_UnixRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(realFile, []byte("name: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(dir, "bundle.yaml")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBundleFile(linkFile); err == nil {
		t.Fatal("expected ReadBundleFile to refuse symlink")
	}
}
