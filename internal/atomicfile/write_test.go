// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package atomicfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteAndWriteNew(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "config.yaml")

	if err := Write(target, []byte("first"), 0o600); err != nil {
		t.Fatalf("Write first: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "first" {
		t.Fatalf("read back: got=%q err=%v", string(got), err)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(target)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("perm = %04o, want 0600", info.Mode().Perm())
		}
	}

	if err := Write(target, []byte("second"), 0o600); err != nil {
		t.Fatalf("Write overwrite: %v", err)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "second" {
		t.Fatalf("overwrite got=%q, want second", string(got))
	}

	newTarget := filepath.Join(dir, "exclusive.key")
	if err := WriteNew(newTarget, []byte("key1"), 0o600); err != nil {
		t.Fatalf("WriteNew fresh: %v", err)
	}
	if err := WriteNew(newTarget, []byte("key2"), 0o600); err == nil {
		t.Fatal("WriteNew must fail when target already exists")
	}
	got, _ = os.ReadFile(newTarget)
	if string(got) != "key1" {
		t.Fatalf("existing file mutated: got=%q, want key1", string(got))
	}

	failTarget := filepath.Join(dir, "aborted.txt")
	errBoom := errors.New("boom")
	if err := WriteFunc(failTarget, 0o600, func(_ io.Writer) error { return errBoom }); !errors.Is(err, errBoom) {
		t.Fatalf("expected boom error, got %v", err)
	}
	if _, err := os.Stat(failTarget); !os.IsNotExist(err) {
		t.Fatalf("failed write should not create target, stat err=%v", err)
	}

	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-watchman-") {
			t.Fatalf("leftover temp file %q", entry.Name())
		}
	}
}
