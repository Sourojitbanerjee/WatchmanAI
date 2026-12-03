// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package secperm centralizes cross-platform checks for file permission bits on
// secret-bearing and security-state files. On Unix platforms, kernel mode bits
// are enforced fail-closed; on Windows, Go's fs.FileMode only reflects the
// read-only bit rather than NTFS ACLs, so mode-bit checks are documented as
// non-meaningful.
package secperm
