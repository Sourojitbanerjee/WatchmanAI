// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// TestPhase16T09ConfigSymlinkSwapRace continuously swaps a config path between
// a regular file and a symlink to a different config while readStableRegularFile
// runs. The stat/open/SameFile checks and O_NOFOLLOW must never return the
// symlink target's content.
func TestPhase16T09ConfigSymlinkSwapRace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on Windows; see T-14")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "watchman.yaml")
	outside := filepath.Join(t.TempDir(), "secret.yaml")
	const realCfg = "version: 1\n"
	const decoyCfg = "version: 1\nlogging:\n  format: json\n"
	if err := os.WriteFile(path, []byte(realCfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(outside, []byte(decoyCfg), 0o600); err != nil {
		t.Fatalf("write decoy: %v", err)
	}

	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		staged := filepath.Join(dir, "watchman.staged")
		for !stop.Load() {
			_ = os.Remove(path)
			_ = os.Symlink(outside, path)
			_ = os.Remove(path)
			if werr := os.WriteFile(staged, []byte(realCfg), 0o600); werr == nil {
				_ = os.Rename(staged, path)
			}
		}
		_ = os.Remove(path)
		_ = os.WriteFile(path, []byte(realCfg), 0o600)
	}()

	reads := 0
	for i := 0; i < 400; i++ {
		data, err := readStableRegularFile(path)
		if err != nil {
			continue
		}
		reads++
		if string(data) == decoyCfg {
			stop.Store(true)
			<-done
			t.Fatal("config symlink swap race returned symlink target content")
		}
		if string(data) != realCfg {
			stop.Store(true)
			<-done
			t.Fatalf("unexpected config content during race: %q", string(data))
		}
	}
	stop.Store(true)
	<-done
	if reads == 0 {
		t.Fatal("race harness never observed a successful config read")
	}
}

func TestPhase16SandboxNetworkModeValidation(t *testing.T) {
	def := Defaults()
	if def.Sandbox.NetworkMode != SandboxNetworkInherit {
		t.Fatalf("default sandbox.network_mode=%q, want %q", def.Sandbox.NetworkMode, SandboxNetworkInherit)
	}

	if _, err := LoadBytes([]byte("version: 1\nsandbox:\n  network_mode: deny\n")); err == nil || !strings.Contains(err.Error(), "sandbox.enabled=true") {
		t.Fatalf("expected deny without sandbox.enabled to fail, got %v", err)
	}
	cfg, err := LoadBytes([]byte("version: 1\nsandbox:\n  enabled: true\n  network_mode: deny\n  workspace: .\n"))
	if err != nil {
		t.Fatalf("expected valid deny config, got %v", err)
	}
	if cfg.Sandbox.NetworkMode != SandboxNetworkDeny {
		t.Fatalf("network_mode=%q, want %q", cfg.Sandbox.NetworkMode, SandboxNetworkDeny)
	}
	if _, err := LoadBytes([]byte("version: 1\nsandbox:\n  network_mode: proxy_only\n")); err == nil {
		t.Fatal("expected unsupported network_mode to fail")
	}
}
