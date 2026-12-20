// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPhase86ConfigDiscoveryRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(target, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := ConfigPathIsSecure(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("ConfigPathIsSecure must reject symlink, got %v", err)
	}
	t.Setenv(EnvConfig, link)
	if got := DiscoverConfigPath(); got != "" {
		t.Fatalf("DiscoverConfigPath must skip symlinked config, got %q", got)
	}
	if got, err := DiscoverConfigPathStrict(); err == nil || got != "" {
		t.Fatalf("DiscoverConfigPathStrict must fail closed on symlink, got (%q, %v)", got, err)
	}
}
