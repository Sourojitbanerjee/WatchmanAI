// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package filescan

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestScanPaths_UnixRefusesSymlinkAndFIFOWithoutHanging(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(target, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "CLAUDE.md")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(dir, "SKILL.md")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ScanPaths([]string{linkPath, fifoPath}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Refused) != 2 {
		t.Fatalf("expected both symlink and FIFO context files refused, got %+v", res.Refused)
	}
}
