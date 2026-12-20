// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package killswitch

import (
	"errors"
	"sync"
	"testing"
)

func TestConnRegistryBoundedGlobalAndPerSession(t *testing.T) {
	reg := NewConnRegistryWithLimits(5, 2)

	// Session A can register up to 2 connections.
	idA1, err := reg.RegisterBounded("sess-a", "agent-1", func() {})
	if err != nil || idA1 == 0 {
		t.Fatalf("expected sess-a conn 1 to succeed, got id=%d err=%v", idA1, err)
	}
	idA2, err := reg.RegisterBounded("sess-a", "agent-1", func() {})
	if err != nil || idA2 == 0 {
		t.Fatalf("expected sess-a conn 2 to succeed, got id=%d err=%v", idA2, err)
	}
	if _, err := reg.RegisterBounded("sess-a", "agent-1", func() {}); !errors.Is(err, ErrSessionConnLimitReached) {
		t.Fatalf("expected ErrSessionConnLimitReached, got %v", err)
	}
	if reg.SessionLen("sess-a") != 2 {
		t.Fatalf("expected sess-a len 2, got %d", reg.SessionLen("sess-a"))
	}

	// Fill remaining global capacity (3 more) across other sessions.
	idB1, err := reg.RegisterBounded("sess-b", "agent-2", func() {})
	if err != nil {
		t.Fatalf("sess-b conn 1 failed: %v", err)
	}
	idB2, err := reg.RegisterBounded("sess-b", "agent-2", func() {})
	if err != nil {
		t.Fatalf("sess-b conn 2 failed: %v", err)
	}
	idC1, err := reg.RegisterBounded("sess-c", "agent-3", func() {})
	if err != nil {
		t.Fatalf("sess-c conn 1 failed: %v", err)
	}
	if reg.Len() != 5 {
		t.Fatalf("expected total len 5, got %d", reg.Len())
	}

	// Next global registration must fail closed.
	if _, err := reg.RegisterBounded("sess-d", "agent-4", func() {}); !errors.Is(err, ErrConnLimitReached) {
		t.Fatalf("expected ErrConnLimitReached, got %v", err)
	}

	// Unregistering frees both global and per-session slots.
	reg.Unregister(idA1)
	if reg.SessionLen("sess-a") != 1 || reg.Len() != 4 {
		t.Fatalf("unexpected counts after unregister: sess-a=%d total=%d", reg.SessionLen("sess-a"), reg.Len())
	}
	if _, err := reg.RegisterBounded("sess-a", "agent-1", func() {}); err != nil {
		t.Fatalf("expected sess-a slot to reopen after Unregister, got %v", err)
	}

	// CloseMatching also releases per-session counts.
	closed := reg.CloseMatching(false, "sess-b", "")
	if closed != 2 || reg.SessionLen("sess-b") != 0 {
		t.Fatalf("expected 2 closed for sess-b, got closed=%d len=%d", closed, reg.SessionLen("sess-b"))
	}
	_ = idA2
	_ = idB1
	_ = idB2
	_ = idC1
}

func TestConnRegistryBoundedConcurrentStress(t *testing.T) {
	reg := NewConnRegistryWithLimits(64, 8)
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			sid := "sess-" + string(rune('a'+(gid%10)))
			for i := 0; i < 50; i++ {
				id, err := reg.RegisterBounded(sid, "agent", func() {})
				if err == nil {
					reg.Unregister(id)
				}
			}
		}(g)
	}
	wg.Wait()
	if reg.Len() != 0 {
		t.Fatalf("expected 0 leaked connections after stress, got %d", reg.Len())
	}
}
