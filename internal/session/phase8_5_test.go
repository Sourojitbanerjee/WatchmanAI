// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestSessionBindToolsBoundedAndReaperCleansExpired(t *testing.T) {
	st := NewStore(StoreOptions{
		MaxSessions: 16,
		TTL:         30 * time.Millisecond,
	})
	s, err := st.GetOrCreate("sess-reap-1")
	if err != nil {
		t.Fatalf("GetOrCreate: %v", err)
	}

	// BindTools must bound inventory at 4096 even if caller supplies 10000.
	tools := make([]string, 6000)
	for i := range tools {
		tools[i] = fmt.Sprintf("tool-%d", i)
	}
	s.BindTools(tools)
	if has, ok := s.CheckBoundTool("tool-0"); !has || !ok {
		t.Fatalf("expected tool-0 to be bound")
	}
	if has, ok := s.CheckBoundTool("tool-5999"); !has || ok {
		t.Fatalf("expected tool-5999 beyond cap to be rejected")
	}

	// Wait past TTL and verify StartReaper cleans up without manual access.
	time.Sleep(45 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st.StartReaper(ctx, 10*time.Millisecond)

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if st.PruneExpired() == 0 && st.Count() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.Count() != 0 {
		t.Fatalf("expected expired session to be reaped, count=%d", st.Count())
	}
}
