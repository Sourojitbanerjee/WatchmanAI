// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"strings"
	"testing"
)

func TestEventSanitizeRedactsSecrets(t *testing.T) {
	ev := Event{
		Category: CategoryDecision,
		Event:    "blocked",
		Message:  "Authorization: Bearer supersecrettoken1234567890",
		Target:   "https://user:pass@example.com/path?token=secret123",
		AgentRef: HashRef("a", "agent-1"),
	}.Sanitize()
	if strings.Contains(ev.Message, "supersecrettoken") {
		t.Fatalf("bearer token leaked: %q", ev.Message)
	}
	if strings.Contains(ev.Target, "user:pass") || strings.Contains(ev.Target, "secret123") {
		t.Fatalf("URL credentials leaked: %q", ev.Target)
	}
	if ev.AgentRef == "" || strings.Contains(ev.AgentRef, "agent-1") {
		t.Fatalf("agent reference not hashed: %q", ev.AgentRef)
	}
	if ev.Level != LevelInfo || ev.Timestamp == "" {
		t.Fatalf("defaults not applied: %+v", ev)
	}
}

func TestHashRefStableAndDistinct(t *testing.T) {
	a := HashRef("a", "agent-1")
	b := HashRef("a", "agent-1")
	c := HashRef("s", "agent-1")
	if a != b {
		t.Fatal("hash reference is not stable")
	}
	if a == c {
		t.Fatal("agent and session references collide")
	}
	if HashRef("a", "") != "" {
		t.Fatal("empty identity must produce an empty reference")
	}
}

func TestLevelFiltering(t *testing.T) {
	if LevelRank(LevelDebug) >= LevelRank(LevelInfo) || LevelRank(LevelWarn) <= LevelRank(LevelInfo) {
		t.Fatal("level ranks are not ordered")
	}
	exp := &countingExporter{}
	runner, err := NewRunner(RunnerOptions{Exporter: exp, MinLevel: LevelWarn})
	if err != nil {
		t.Fatal(err)
	}
	runner.Start()
	if !runner.Emit(Event{Category: CategorySystem, Level: LevelInfo, Event: "info_only"}) {
		t.Fatal("filtered event must be treated as accepted")
	}
	if !runner.Emit(Event{Category: CategorySystem, Level: LevelError, Event: "error"}) {
		t.Fatal("error event rejected")
	}
	if err := runner.Close(testContext(t)); err != nil {
		t.Fatal(err)
	}
	if exp.count() != 1 {
		t.Fatalf("level filter exported %d events, want 1", exp.count())
	}
}
