// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package flightrecorder_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
)

func TestFlightRecorderCrashWriterHelperProcess(t *testing.T) {
	if os.Getenv("WATCHMAN_FR_CRASH_HELPER") != "1" {
		return
	}
	dir := os.Getenv("WATCHMAN_FR_CRASH_DIR")
	r, err := flightrecorder.Open(flightrecorder.Config{Dir: dir, FsyncPolicy: flightrecorder.FsyncEveryEntry})
	if err != nil {
		os.Exit(2)
	}
	if _, err := r.RecordInput(context.Background(), receipt.BuildInput{
		Transport: "fetch", RequestedOperation: "GET", Target: "https://example.com/crash",
		Verdict: decision.VerdictAllow,
	}); err != nil {
		os.Exit(3)
	}
	// Simulate abrupt process death: bypass Close so the kernel drops the lock
	// while the diagnostic recorder.lease stays behind as a stale lease.
	os.Exit(0)
}

func TestFlightRecorderCrashRecoveryAndStaleLeaseReplacement(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "crash")
	cmd := exec.Command(os.Args[0], "-test.run=^TestFlightRecorderCrashWriterHelperProcess$")
	cmd.Env = append(os.Environ(), "WATCHMAN_FR_CRASH_HELPER=1", "WATCHMAN_FR_CRASH_DIR="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("crash helper failed: %v output=%s", err, out)
	}
	leasePath := filepath.Join(dir, "recorder.lease")
	staleLease, err := os.ReadFile(leasePath)
	if err != nil || len(staleLease) == 0 {
		t.Fatalf("expected stale lease after crash: err=%v data=%q", err, string(staleLease))
	}

	// The kernel lock was released by process exit; a new writer must recover
	// despite the stale lease, resume the chain, and replace the lease.
	r, err := flightrecorder.Open(flightrecorder.Config{Dir: dir, FsyncPolicy: flightrecorder.FsyncEveryEntry})
	if err != nil {
		t.Fatalf("open after simulated crash: %v", err)
	}
	st, err := r.Status()
	if err != nil || st.HeadSequence != 1 {
		t.Fatalf("expected recovered head sequence 1, status=%+v err=%v", st, err)
	}
	if _, err := r.RecordInput(context.Background(), receipt.BuildInput{
		Transport: "fetch", RequestedOperation: "GET", Target: "https://example.com/after-crash",
		Verdict: decision.VerdictAllow,
	}); err != nil {
		t.Fatalf("record after crash recovery: %v", err)
	}
	newLease, err := os.ReadFile(leasePath)
	if err != nil || bytes.Equal(newLease, staleLease) {
		t.Fatalf("new writer did not replace stale lease: err=%v data=%q", err, string(newLease))
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leasePath); !os.IsNotExist(err) {
		t.Fatalf("clean Close after crash recovery must remove lease: %v", err)
	}
}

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
