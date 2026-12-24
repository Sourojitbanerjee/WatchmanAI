// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package securefile

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// TestPhase16T09SymlinkSwapRace continuously swaps the target path between a
// regular file and a symlink to an outside secret while Read runs with
// RejectSymlink=true. O_NOFOLLOW plus the Lstat/Stat SameFile check must prevent
// the outside secret from ever being returned.
func TestPhase16T09SymlinkSwapRace(t *testing.T) {
	if testing.Short() {
		t.Skip("symlink swap race skipped in short mode")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	outside := filepath.Join(t.TempDir(), "secret.txt")
	const insideData = "safe=1\n"
	const secretData = "TOPSECRET-SYMLINK-TARGET\n"
	if err := os.WriteFile(path, []byte(insideData), 0o600); err != nil {
		t.Fatalf("write inside: %v", err)
	}
	if err := os.WriteFile(outside, []byte(secretData), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		staged := filepath.Join(dir, "config.staged")
		for !stop.Load() {
			_ = os.Remove(path)
			_ = os.Symlink(outside, path)
			_ = os.Remove(path)
			if werr := os.WriteFile(staged, []byte(insideData), 0o600); werr == nil {
				_ = os.Rename(staged, path)
			}
		}
		_ = os.Remove(path)
		_ = os.WriteFile(path, []byte(insideData), 0o600)
	}()

	leaked := false
	reads := 0
	for i := 0; i < 400; i++ {
		data, err := Read(path, Options{
			MaxBytes:        4096,
			DisallowedPerms: DisallowGroupOrWorldWrite,
			RejectSymlink:   true,
		})
		if err != nil {
			continue
		}
		reads++
		if string(data) == secretData {
			leaked = true
			break
		}
		if string(data) != insideData {
			t.Fatalf("unexpected content read during race: %q", string(data))
		}
	}
	stop.Store(true)
	<-done
	if leaked {
		t.Fatal("symlink swap race leaked outside secret content")
	}
	if reads == 0 {
		t.Fatal("race harness never observed a successful safe read; test is not exercising reads")
	}
}
