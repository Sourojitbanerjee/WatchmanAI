// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package securefile provides bounded, race-resistant reads for local security
// material such as configuration files, tokens, and cryptographic keys.
package securefile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/secperm"
)

// ErrUnsupportedSecureOpen indicates the current platform lacks nonblocking,
// symlink-resistant file opening primitives.
var ErrUnsupportedSecureOpen = errors.New("secure file open unsupported on this platform")

// DisallowGroupOrWorldWrite rejects group-write and world-access/write bits.
const DisallowGroupOrWorldWrite fs.FileMode = 0o022

// DisallowGroupOrWorldAccess rejects all group and world permission bits.
const DisallowGroupOrWorldAccess fs.FileMode = 0o077

// Options controls security checks enforced by Read.
type Options struct {
	MaxBytes        int64
	DisallowedPerms fs.FileMode
	RejectSymlink   bool
	OwnedState      bool
}

// OpenRegularNonblocking opens path without blocking on FIFOs or special devices.
func OpenRegularNonblocking(path string) (*os.File, error) {
	return openRegularNonblocking(path)
}

// Read opens a bounded regular file while guarding against symlink escapes,
// FIFOs/devices, overly permissive permissions, and TOCTOU file replacement.
func Read(path string, opts Options) ([]byte, error) {
	if opts.MaxBytes <= 0 {
		return nil, fmt.Errorf("secure file max bytes must be positive")
	}
	clean := filepath.Clean(path)
	before, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	resolved := clean
	if before.Mode()&os.ModeSymlink != 0 {
		if opts.RejectSymlink {
			return nil, fmt.Errorf("%q must not be a symlink", clean)
		}
		resolved, err = filepath.EvalSymlinks(clean)
		if err != nil {
			return nil, fmt.Errorf("resolve symlink: %w", err)
		}
		dirReal, dirErr := filepath.EvalSymlinks(filepath.Dir(clean))
		if dirErr != nil {
			return nil, fmt.Errorf("resolve directory: %w", dirErr)
		}
		root, rootErr := filepath.Abs(dirReal)
		if rootErr != nil {
			return nil, fmt.Errorf("resolve directory: %w", rootErr)
		}
		target, targetErr := filepath.Abs(resolved)
		if targetErr != nil {
			return nil, fmt.Errorf("resolve target: %w", targetErr)
		}
		rel, relErr := filepath.Rel(root, target)
		if relErr != nil {
			return nil, fmt.Errorf("resolve relative target: %w", relErr)
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("symlink %q escapes its containing directory", clean)
		}
		before, err = os.Lstat(resolved)
		if err != nil {
			return nil, err
		}
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", clean)
	}
	if err := checkPerm(clean, before, opts); err != nil {
		return nil, err
	}

	f, err := openRegularNonblocking(resolved)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, fmt.Errorf("%q changed during secure open", clean)
	}
	if err := checkPerm(clean, after, opts); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(f, opts.MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > opts.MaxBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", clean, opts.MaxBytes)
	}
	return data, nil
}

func checkPerm(clean string, info fs.FileInfo, opts Options) error {
	if opts.OwnedState {
		if err := secperm.OwnedGroupWritableAllowed(info); err != nil {
			return fmt.Errorf("%q %w", clean, err)
		}
		return nil
	}
	if secperm.TooPermissive(info.Mode().Perm(), opts.DisallowedPerms) {
		return fmt.Errorf("%q has insecure permissions %04o", clean, info.Mode().Perm())
	}
	return nil
}
