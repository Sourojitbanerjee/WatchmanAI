// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package flightrecorder

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openFileProtected(path string, flags int, perm os.FileMode) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, uint32(perm))
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %q must not be a symlink", ErrUnsafeStoragePath, path)
		}
		if errors.Is(err, syscall.ENXIO) {
			return nil, fmt.Errorf("%w: %q is not a regular file", ErrUnsafeStoragePath, path)
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
