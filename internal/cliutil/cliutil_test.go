// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
)

func TestExitCodes(t *testing.T) {
	t.Parallel()

	if ExitCodeError(ExitConfig, nil) != nil {
		t.Fatal("ExitCodeError(nil) should return nil")
	}
	err := ExitCodeError(ExitConfig, errors.New("bad yaml"))
	if ExitCodeOf(err) != ExitConfig {
		t.Fatalf("ExitCodeOf = %d, want %d", ExitCodeOf(err), ExitConfig)
	}
	if ExitCodeOf(errors.New("plain")) != ExitGeneral {
		t.Fatalf("ExitCodeOf plain = %d, want %d", ExitCodeOf(errors.New("plain")), ExitGeneral)
	}
}

func TestResolveHomeDir(t *testing.T) {
	orig := WatchmanHome
	t.Cleanup(func() { WatchmanHome = orig })

	WatchmanHome = ""
	t.Setenv(EnvHome, "/tmp/env-watchman")
	got, err := ResolveHomeDir()
	if err != nil || got != "/tmp/env-watchman" {
		t.Fatalf("ResolveHomeDir env = (%q, %v)", got, err)
	}

	WatchmanHome = "/tmp/flag-watchman"
	got, err = ResolveHomeDir()
	if err != nil || got != "/tmp/flag-watchman" {
		t.Fatalf("ResolveHomeDir flag = (%q, %v)", got, err)
	}
}

func TestSourceVersionFromBuildSettings(t *testing.T) {
	t.Parallel()

	got := sourceVersionFromBuildSettings([]debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef"},
		{Key: "vcs.time", Value: "2026-12-03T10:00:00Z"},
		{Key: "vcs.modified", Value: "false"},
	})
	if got != "0.0.0-dev.20261203.g0123456789ab" {
		t.Fatalf("got %q", got)
	}

	dirty := sourceVersionFromBuildSettings([]debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef"},
	})
	if dirty != "0.0.0-dev.unknown-date.g0123456789ab.dirty" {
		t.Fatalf("expected dirty fallback when vcs.modified omitted, got %q", dirty)
	}
}

func TestDiscoverConfigPathStrict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "watchman.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv(EnvConfig, cfgPath)
	got, err := DiscoverConfigPathStrict()
	if err != nil || got != cfgPath {
		t.Fatalf("DiscoverConfigPathStrict = (%q, %v), want %q", got, err, cfgPath)
	}

	if err := os.Chmod(cfgPath, 0o666); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := DiscoverConfigPathStrict(); err == nil {
		t.Fatal("DiscoverConfigPathStrict must fail closed on group/world-writable config")
	}
	if got := DiscoverConfigPath(); got != "" {
		t.Fatalf("DiscoverConfigPath should skip insecure config, got %q", got)
	}
	if err := ConfigPathIsSecure(dir); err == nil {
		t.Fatal("ConfigPathIsSecure must reject a directory")
	}
}

func TestLoadConfigOrDefaultAndDisplayVersion(t *testing.T) {
	t.Parallel()

	def, err := LoadConfigOrDefault("")
	if err != nil || def == nil {
		t.Fatalf("LoadConfigOrDefault empty failed: %v", err)
	}
	if _, err := LoadConfigOrDefault("/nonexistent/watchman.yaml"); err == nil {
		t.Fatal("LoadConfigOrDefault missing file should fail")
	}
	if DisplayVersion() == "" {
		t.Fatal("DisplayVersion must not be empty")
	}
}
