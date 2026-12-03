// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package securefile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestReadSecurityBoundaries(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	secretPath := filepath.Join(dir, "token.txt")
	if err := os.WriteFile(secretPath, []byte("secret-value"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	t.Run("valid bounded read", func(t *testing.T) {
		got, err := Read(secretPath, Options{
			MaxBytes:        1024,
			DisallowedPerms: DisallowGroupOrWorldAccess,
			RejectSymlink:   true,
		})
		if err != nil {
			t.Fatalf("Read valid file failed: %v", err)
		}
		if string(got) != "secret-value" {
			t.Fatalf("got %q, want secret-value", string(got))
		}
	})

	t.Run("rejects non-positive max bytes", func(t *testing.T) {
		if _, err := Read(secretPath, Options{MaxBytes: 0}); err == nil {
			t.Fatal("expected error for MaxBytes=0")
		}
	})

	t.Run("rejects oversized file", func(t *testing.T) {
		if _, err := Read(secretPath, Options{MaxBytes: 4}); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected exceeds error, got %v", err)
		}
	})

	t.Run("rejects directory", func(t *testing.T) {
		if _, err := Read(dir, Options{MaxBytes: 1024}); err == nil {
			t.Fatal("expected directory read to fail")
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("rejects permissive file", func(t *testing.T) {
			permPath := filepath.Join(dir, "loose.txt")
			if err := os.WriteFile(permPath, []byte("x"), 0o644); err != nil {
				t.Fatalf("write loose: %v", err)
			}
			if _, err := Read(permPath, Options{MaxBytes: 1024, DisallowedPerms: DisallowGroupOrWorldAccess}); err == nil {
				t.Fatal("expected 0644 to fail DisallowGroupOrWorldAccess")
			}
		})

		t.Run("symlink handling", func(t *testing.T) {
			sub := filepath.Join(dir, "mount")
			if err := os.Mkdir(sub, 0o750); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			target := filepath.Join(sub, "real.txt")
			if err := os.WriteFile(target, []byte("mounted"), 0o600); err != nil {
				t.Fatalf("write target: %v", err)
			}
			inLink := filepath.Join(sub, "current")
			if err := os.Symlink("real.txt", inLink); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			if _, err := Read(inLink, Options{MaxBytes: 1024, RejectSymlink: true}); err == nil {
				t.Fatal("expected RejectSymlink=true to reject symlink")
			}
			data, err := Read(inLink, Options{MaxBytes: 1024, RejectSymlink: false})
			if err != nil || string(data) != "mounted" {
				t.Fatalf("expected contained symlink to succeed, got data=%q err=%v", string(data), err)
			}

			outside := filepath.Join(dir, "outside.txt")
			if err := os.WriteFile(outside, []byte("escape"), 0o600); err != nil {
				t.Fatalf("write outside: %v", err)
			}
			escapeLink := filepath.Join(sub, "escape")
			if err := os.Symlink("../outside.txt", escapeLink); err != nil {
				t.Fatalf("escape symlink: %v", err)
			}
			if _, err := Read(escapeLink, Options{MaxBytes: 1024, RejectSymlink: false}); err == nil {
				t.Fatal("expected escaping symlink to be rejected")
			}
		})

		t.Run("rejects FIFO without blocking", func(t *testing.T) {
			fifoPath := filepath.Join(dir, "pipe.fifo")
			if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
				t.Fatalf("mkfifo: %v", err)
			}
			if _, err := Read(fifoPath, Options{MaxBytes: 1024}); err == nil {
				t.Fatal("expected FIFO read to fail closed")
			}
		})

		t.Run("owned state permissions", func(t *testing.T) {
			ownedPath := filepath.Join(dir, "owned-state.json")
			if err := os.WriteFile(ownedPath, []byte(`{"seq":1}`), 0o660); err != nil {
				t.Fatalf("write owned state: %v", err)
			}
			data, err := Read(ownedPath, Options{MaxBytes: 1024, OwnedState: true, RejectSymlink: true})
			if err != nil || string(data) != `{"seq":1}` {
				t.Fatalf("expected 0660 owned state to succeed, got data=%q err=%v", string(data), err)
			}
			if err := os.Chmod(ownedPath, 0o664); err != nil {
				t.Fatalf("chmod 0664: %v", err)
			}
			if _, err := Read(ownedPath, Options{MaxBytes: 1024, OwnedState: true, RejectSymlink: true}); err == nil {
				t.Fatal("expected 0664 owned state to be rejected")
			}
		})
	}
}
