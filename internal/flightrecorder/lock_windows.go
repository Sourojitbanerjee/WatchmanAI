// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package flightrecorder

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	lockfileExclusiveLock   = 0x00000002
	lockfileFailImmediately = 0x00000001
	winErrorLockViolation   = 33
)

var (
	kernel32DLL      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32DLL.NewProc("LockFileEx")
	procUnlockFileEx = kernel32DLL.NewProc("UnlockFileEx")
)

type advisoryLock struct {
	f *os.File
}

func acquireFileLock(lockPath string) (*advisoryLock, error) {
	f, err := openSafeFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open recorder lock: %w", err)
	}
	var ol syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		uintptr(f.Fd()),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		_ = f.Close()
		if errno, ok := callErr.(syscall.Errno); ok && uintptr(errno) == winErrorLockViolation {
			return nil, fmt.Errorf("%w: %s is locked by another process", ErrWriterActive, lockPath)
		}
		return nil, fmt.Errorf("acquire windows recorder lock: %w", callErr)
	}
	return &advisoryLock{f: f}, nil
}

func (l *advisoryLock) release() {
	if l == nil || l.f == nil {
		return
	}
	var ol syscall.Overlapped
	_, _, _ = procUnlockFileEx.Call(
		uintptr(l.f.Fd()),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	_ = l.f.Close()
	l.f = nil
}
