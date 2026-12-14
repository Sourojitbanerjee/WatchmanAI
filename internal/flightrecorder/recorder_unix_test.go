// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package flightrecorder_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
)

func TestFlightRecorderRejectsFIFOWithoutHanging(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "fifo-ev")
	r, err := flightrecorder.Open(flightrecorder.Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	fifoSeg := filepath.Join(dir, "segments", "seg-000001.jsonl")
	if err := syscall.Mkfifo(fifoSeg, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	defer func() { _ = os.Remove(fifoSeg) }()

	// Open must fail cleanly with ErrUnsafeStoragePath rather than blocking on FIFO open.
	if _, err := flightrecorder.Open(flightrecorder.Config{Dir: dir}); !errors.Is(err, flightrecorder.ErrUnsafeStoragePath) {
		t.Fatalf("expected ErrUnsafeStoragePath on FIFO segment, got %v", err)
	}
}
