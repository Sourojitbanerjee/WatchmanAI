// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"os"
	"path/filepath"
	"strings"
)

// EnvHome is the environment variable overriding the Watchman home directory.
const EnvHome = "WATCHMAN_HOME"

// WatchmanHome may be set by the root --home persistent flag.
var WatchmanHome string

// ResolveHomeDir returns the Watchman home directory from --home, WATCHMAN_HOME,
// or ~/.watchman.
func ResolveHomeDir() (string, error) {
	if v := strings.TrimSpace(WatchmanHome); v != "" {
		return filepath.Clean(v), nil
	}
	if v := strings.TrimSpace(os.Getenv(EnvHome)); v != "" {
		return filepath.Clean(v), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".watchman"), nil
}
