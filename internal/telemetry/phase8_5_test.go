// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRunnerCloseCancelsRetryBackoffPromptly(t *testing.T) {
	exp := &countingExporter{err: errors.New("down")}
	runner, err := NewRunner(RunnerOptions{
		Exporter:       exp,
		MaxRetries:     5,
		InitialBackoff: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	runner.Start()
	runner.Emit(Event{Category: CategorySystem, Level: LevelInfo, Event: "backoff_cancel"})

	// Give worker a moment to enter retry backoff, then verify Close returns promptly (< 500ms).
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := runner.Close(ctx); err != nil {
		t.Fatalf("expected prompt Close during retry backoff, got err=%v (elapsed=%v)", err, time.Since(start))
	}
}
