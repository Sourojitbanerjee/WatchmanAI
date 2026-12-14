// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package flightrecorder_test

import (
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func BenchmarkFlightRecorderAppendSigned(b *testing.B) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	rec, err := flightrecorder.Open(flightrecorder.Config{
		Dir:                filepath.Join(b.TempDir(), "bench-fr"),
		SigningKey:         priv,
		MaxEntriesPerFile:  100000,
		MaxStorageBytes:    512 * 1024 * 1024,
		FsyncPolicy:        flightrecorder.FsyncCheckpoint,
		CheckpointInterval: 10000,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = rec.Close() }()

	in := testInput(1)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := rec.RecordInput(b.Context(), in); err != nil {
			b.Fatal(err)
		}
	}
}
