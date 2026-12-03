// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package securefile

import (
	"os"
	"path/filepath"
	"strings"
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
}
