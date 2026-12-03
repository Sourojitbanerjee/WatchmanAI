// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package atomicfile provides crash-safe, durable file write primitives using
// temp-file creation, fsync, and atomic rename or exclusive hard-link publish.
package atomicfile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type tempFile interface {
	Name() string
	Write([]byte) (int, error)
	Chmod(os.FileMode) error
	Sync() error
	Close() error
}

// Write atomically and durably writes data to path with the given permissions.
func Write(path string, data []byte, perm os.FileMode) error {
	return WriteFunc(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteNew atomically and durably creates path only if it does not already
// exist, closing the stat-then-rename race via os.Link.
func WriteNew(path string, data []byte, perm os.FileMode) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	tmp, err := os.CreateTemp(dir, ".tmp-watchman-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	return finalizePublish(
		tmp,
		clean,
		perm,
		func(w io.Writer) error {
			_, writeErr := w.Write(data)
			return writeErr
		},
		os.Link,
		"publishing new file",
	)
}

// WriteFunc atomically and durably writes streamed bytes from writeFn to path.
func WriteFunc(path string, perm os.FileMode, writeFn func(io.Writer) error) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	tmp, err := os.CreateTemp(dir, ".tmp-watchman-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	return finalizePublish(tmp, clean, perm, writeFn, os.Rename, "renaming temp file")
}

func finalizePublish(
	f tempFile,
	targetPath string,
	perm os.FileMode,
	writeFn func(io.Writer) error,
	publish func(string, string) error,
	publishOp string,
) error {
	tmpPath := f.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if err := writeFn(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("writing temp file: %w", err)
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("setting file permissions: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("syncing temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing temp file: %w", err)
	}
	if err := publish(tmpPath, targetPath); err != nil {
		return fmt.Errorf("%s: %w", publishOp, err)
	}
	syncDir(filepath.Dir(targetPath))
	return nil
}

func syncDir(dir string) {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
