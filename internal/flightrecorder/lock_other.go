// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package flightrecorder

import "os"

type advisoryLock struct {
	f *os.File
}

func acquireFileLock(lockPath string) (*advisoryLock, error) {
	f, err := openSafeFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return &advisoryLock{f: f}, nil
}

func (l *advisoryLock) release() {
	if l == nil || l.f == nil {
		return
	}
	_ = l.f.Close()
	l.f = nil
}
