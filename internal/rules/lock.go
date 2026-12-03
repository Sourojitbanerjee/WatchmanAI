// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
)

const lockFilename = "bundle.lock"

// LockFile captures provenance metadata for an installed rule bundle.
type LockFile struct {
	InstalledVersion  string `yaml:"installed_version"`
	InstalledAt       string `yaml:"installed_at"`
	Source            string `yaml:"source"`
	LastCheck         string `yaml:"last_check"`
	BundleSHA256      string `yaml:"bundle_sha256"`
	SignerFingerprint string `yaml:"signer_fingerprint"`
	Unsigned          bool   `yaml:"unsigned"`
}

// ReadLockFile parses a bundle.lock YAML artifact.
func ReadLockFile(path string) (*LockFile, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read lock file: %w", err)
	}
	var lf LockFile
	if err := yaml.Unmarshal(data, &lf); err != nil {
		return nil, fmt.Errorf("parse lock file: %w", err)
	}
	return &lf, nil
}

// WriteLockFile atomically writes lf with mode 0o600.
func WriteLockFile(path string, lf *LockFile) error {
	clean := filepath.Clean(path)
	data, err := yaml.Marshal(lf)
	if err != nil {
		return fmt.Errorf("marshal lock file: %w", err)
	}
	if err := atomicfile.Write(clean, data, 0o600); err != nil {
		return fmt.Errorf("write lock file: %w", err)
	}
	return nil
}
