// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"sync"
	"testing"
	"time"
)

func TestSessionIsolationCapacityAndTTLEviction(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	store := NewStore(StoreOptions{MaxSessions: 2, TTL: 5 * time.Minute, Now: clock})

	s1, err := store.GetOrCreate("sess-alpha")
	if err != nil {
		t.Fatalf("GetOrCreate sess-alpha: %v", err)
	}
	if err := s1.MarkInitializeStarted("alice", "2026-07-28", clock()); err != nil {
		t.Fatalf("MarkInitializeStarted s1: %v", err)
	}
	s1.CompleteInitialize("2026-07-28", "up-1", clock())
	s1.BindTools([]string{"read_file"})
	s1.RecordSignal(SignalBlock, 3.0)

	// Cross-session isolation: sess-beta must start completely fresh and clean.
	s2, err := store.GetOrCreate("sess-beta")
	if err != nil {
		t.Fatalf("GetOrCreate sess-beta: %v", err)
	}
	if s2.Initialized() || s2.EscalationLevel() != 0 || s2.ThreatScore() != 0 {
		t.Fatalf("session state leaked across sessions: %+v", s2)
	}
	hasBase, _ := s2.CheckBoundTool("exec_shell")
	if hasBase {
		t.Fatal("sess-beta must not inherit sess-alpha tool inventory baseline")
	}

	// Caller identity mismatch must fail closed.
	if err := s1.ValidateAccess("eve", true, clock()); err != ErrIdentityMismatch {
		t.Fatalf("expected ErrIdentityMismatch, got %v", err)
	}

	// Capacity enforcement.
	if _, err := store.GetOrCreate("sess-gamma"); err != ErrCapacity {
		t.Fatalf("expected ErrCapacity at cap=2, got %v", err)
	}

	// Advance clock past TTL -> stale sessions evicted cleanly.
	advance(6 * time.Minute)
	if _, err := store.GetOrCreate("sess-gamma"); err != nil {
		t.Fatalf("expected stale sessions evicted after TTL, got %v", err)
	}
	if _, ok := store.Get("sess-alpha"); ok {
		t.Fatal("expired sess-alpha should have been evicted")
	}

	// Invalid IDs fail closed.
	for _, bad := range []string{"", "bad\nid", stringsRepeat("a", MaxSessionIDBytes+1)} {
		if _, err := store.GetOrCreate(bad); err != ErrInvalidSessionID {
			t.Fatalf("expected ErrInvalidSessionID for %q, got %v", bad, err)
		}
	}
}

func stringsRepeat(s string, n int) string {
	b := make([]byte, n*len(s))
	for i := 0; i < n; i++ {
		copy(b[i*len(s):], s)
	}
	return string(b)
}
