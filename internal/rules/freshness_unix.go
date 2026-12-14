// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// WithFreshnessLock acquires an exclusive advisory flock around freshness state operations.
func WithFreshnessLock(rulesDir string, fn func() error) error {
	lockPath := filepath.Join(rulesDir, freshnessFilename+".lock")
	f, err := os.OpenFile(filepath.Clean(lockPath), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("freshness lock: %w", err)
	}
	defer func() { _ = f.Close() }()
	fd := int(f.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		return fmt.Errorf("freshness lock acquire: %w", err)
	}
	defer func() { _ = syscall.Flock(fd, syscall.LOCK_UN) }()
	return fn()
}
