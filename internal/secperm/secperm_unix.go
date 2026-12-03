// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package secperm

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// Enforced reports whether file-mode permission bits are security-meaningful on
// this operating system.
const Enforced = true

// TooPermissive reports whether perm includes any bit present in disallowed.
func TooPermissive(perm, disallowed fs.FileMode) bool {
	return perm&disallowed != 0
}

// OwnedGroupWritableAllowed validates file permissions for Watchman-owned state
// files. World bits and group-execute bits are rejected unconditionally. Group
// read/write bits are allowed only when the file is owned by the current EUID
// and belongs to one of the current process's groups (supporting container volume
// fsGroup mounts without accepting foreign group writers).
func OwnedGroupWritableAllowed(info fs.FileInfo) error {
	perm := info.Mode().Perm()
	if perm&0o007 != 0 {
		return fmt.Errorf("has world-accessible permissions %04o", perm)
	}
	if perm&0o070 == 0 {
		return nil
	}
	if perm&0o010 != 0 {
		return fmt.Errorf("has group-execute permission %04o", perm)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("has group permissions %04o and file ownership metadata is unavailable", perm)
	}
	if fileUID := int(stat.Uid); fileUID != os.Geteuid() {
		return fmt.Errorf("has group permissions %04o and is owned by uid %d, not current euid %d", perm, fileUID, os.Geteuid())
	}
	fileGID := int(stat.Gid)
	if inProcessGroups(fileGID) {
		return nil
	}
	return fmt.Errorf("has group permissions %04o for gid %d outside current process groups", perm, fileGID)
}

func inProcessGroups(gid int) bool {
	if gid == os.Getegid() || gid == os.Getgid() {
		return true
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if g == gid {
			return true
		}
	}
	return false
}
