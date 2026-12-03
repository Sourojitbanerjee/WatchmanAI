// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package secperm

import "io/fs"

// Enforced reports whether file-mode permission bits are security-meaningful on
// this operating system.
const Enforced = false

// TooPermissive returns false on Windows because Go derives fs.FileMode from
// the read-only attribute rather than NTFS ACLs.
func TooPermissive(_, _ fs.FileMode) bool {
	return false
}

// OwnedGroupWritableAllowed returns nil on Windows where POSIX mode bits do
// not reflect NTFS ACLs.
func OwnedGroupWritableAllowed(_ fs.FileInfo) error {
	return nil
}
