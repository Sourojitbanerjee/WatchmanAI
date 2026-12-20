// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package config

import "os"

// validateConfigFileTrust is a no-op on platforms without POSIX ownership and
// permission semantics. Symlink and TOCTOU checks still apply in load.go.
func validateConfigFileTrust(_ string, _ os.FileInfo) error {
	return nil
}
