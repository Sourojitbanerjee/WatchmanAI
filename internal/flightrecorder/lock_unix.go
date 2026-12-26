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

type advisoryLock struct {
	f *os.File
}

func acquireFileLock(lockPath string) (*advisoryLock, error) {
	f, err := openSafeFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open recorder lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: %s is locked by another process", ErrWriterActive, lockPath)
		}
		return nil, fmt.Errorf("acquire recorder lock: %w", err)
	}
	return &advisoryLock{f: f}, nil
}

func (l *advisoryLock) release() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}
