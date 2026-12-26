// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package flightrecorder

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/secperm"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

func ensureSafeDir(dir string) error {
	clean := filepath.Clean(dir)
	if strings.TrimSpace(clean) == "" || clean == "." {
		return fmt.Errorf("%w: storage directory must not be empty", ErrUnsafeStoragePath)
	}
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory %q must not be a symlink", ErrUnsafeStoragePath, clean)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %q is not a directory", ErrUnsafeStoragePath, clean)
		}
		if runtime.GOOS != "windows" && secperm.TooPermissive(info.Mode().Perm(), 0o077) {
			return fmt.Errorf("%w: directory %q has insecure permissions %04o (want 0700)", ErrUnsafeStoragePath, clean, info.Mode().Perm())
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}

	parent := filepath.Dir(clean)
	if parent != "" && parent != "." && parent != clean {
		if pinfo, perr := os.Lstat(parent); perr == nil {
			if pinfo.Mode()&os.ModeSymlink != 0 {
				// Allow OS temp root symlinks (e.g. /var -> /private/var) only when parent itself is an existing system root;
				// reject if leaf parent doesn't resolve cleanly to a directory.
				resolved, rerr := filepath.EvalSymlinks(parent)
				if rerr != nil {
					return fmt.Errorf("%w: %v", ErrUnsafeStoragePath, rerr)
				}
				ri, serr := os.Stat(resolved)
				if serr != nil || !ri.IsDir() {
					return fmt.Errorf("%w: parent %q invalid", ErrUnsafeStoragePath, parent)
				}
			}
		} else if os.IsNotExist(perr) {
			if mkErr := os.MkdirAll(parent, 0o750); mkErr != nil {
				return mkErr
			}
		} else {
			return perr
		}
	}

	if err := os.Mkdir(clean, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: directory %q changed during creation", ErrUnsafeStoragePath, clean)
	}
	if runtime.GOOS != "windows" && secperm.TooPermissive(info.Mode().Perm(), 0o077) {
		return fmt.Errorf("%w: directory %q created with permissive mode %04o", ErrUnsafeStoragePath, clean, info.Mode().Perm())
	}
	return nil
}

func openSafeFile(path string, flags int, perm os.FileMode) (*os.File, error) {
	clean := filepath.Clean(path)
	before, beforeErr := os.Lstat(clean)
	if beforeErr == nil {
		if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %q must be a regular non-symlink file", ErrUnsafeStoragePath, clean)
		}
		if secperm.TooPermissive(before.Mode().Perm(), securefile.DisallowGroupOrWorldAccess) {
			return nil, fmt.Errorf("%w: %q has insecure permissions %04o", ErrUnsafeStoragePath, clean, before.Mode().Perm())
		}
	} else if !os.IsNotExist(beforeErr) {
		return nil, beforeErr
	}

	f, err := openFileProtected(clean, flags, perm)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %q must be a regular file", ErrUnsafeStoragePath, clean)
	}
	if beforeErr == nil && !os.SameFile(before, after) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %q changed during open", ErrUnsafeStoragePath, clean)
	}
	if secperm.TooPermissive(after.Mode().Perm(), securefile.DisallowGroupOrWorldAccess) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %q created with permissive mode %04o", ErrUnsafeStoragePath, clean, after.Mode().Perm())
	}
	return f, nil
}

// validateReplaceableMetadataPath rejects symlinks, non-regular files, and
// permissive modes at a metadata path that will be atomically replaced.
func validateReplaceableMetadataPath(path string) error {
	clean := filepath.Clean(path)
	info, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %q must be a regular non-symlink file", ErrUnsafeStoragePath, clean)
	}
	if secperm.TooPermissive(info.Mode().Perm(), securefile.DisallowGroupOrWorldAccess) {
		return fmt.Errorf("%w: %q has insecure permissions %04o", ErrUnsafeStoragePath, clean, info.Mode().Perm())
	}
	return nil
}

func readSafeFile(path string, maxBytes int64) ([]byte, error) {
	return securefile.Read(filepath.Clean(path), securefile.Options{
		MaxBytes:        maxBytes,
		DisallowedPerms: securefile.DisallowGroupOrWorldAccess,
		RejectSymlink:   true,
	})
}

func syncDirectory(dir string) error {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	// On Windows, directory handle Sync is unsupported; on Unix/POSIX, propagate any Sync failure.
	if err := d.Sync(); err != nil {
		if runtime.GOOS == "windows" {
			return nil
		}
		return err
	}
	return nil
}
