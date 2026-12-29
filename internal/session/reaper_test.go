// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestSessionReaperDeterministicExpirationAndActivePreservation(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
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

	store := NewStore(StoreOptions{MaxSessions: 10, TTL: 5 * time.Minute, Now: clock})
	ticks := make(chan time.Time, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Calling start twice is idempotent and must not spawn duplicate goroutines.
	var stopCalls int
	var stopMu sync.Mutex
	stopTick := func() {
		stopMu.Lock()
		stopCalls++
		stopMu.Unlock()
	}
	baseG := runtime.NumGoroutine()
	store.startReaperLoop(ctx, ticks, stopTick)
	store.startReaperLoop(ctx, ticks, stopTick)
	stopMu.Lock()
	dupStopped := stopCalls
	stopMu.Unlock()
	if dupStopped != 1 {
		t.Fatalf("duplicate startReaperLoop did not stop redundant ticker: stopCalls=%d, want 1", dupStopped)
	}

	if _, err := store.GetOrCreate("sess-old"); err != nil {
		t.Fatal(err)
	}
	advance(3 * time.Minute)
	if _, err := store.GetOrCreate("sess-active"); err != nil {
		t.Fatal(err)
	}

	// Advance past sess-old TTL (6m) while sess-active is only 3m old.
	advance(3 * time.Minute)
	ticks <- clock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		store.mu.Lock()
		_, hasOld := store.sessions["sess-old"]
		_, hasActive := store.sessions["sess-active"]
		store.mu.Unlock()
		if !hasOld && hasActive {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	store.mu.Lock()
	_, hasOld := store.sessions["sess-old"]
	_, hasActive := store.sessions["sess-active"]
	store.mu.Unlock()
	if hasOld {
		t.Fatal("expired sess-old was not reaped")
	}
	if !hasActive {
		t.Fatal("active sess-active was erroneously reaped")
	}

	// Keep sess-active alive via access, advance past original creation, tick again.
	s, ok := store.Get("sess-active")
	if !ok {
		t.Fatal("expected sess-active present")
	}
	if err := s.ValidateAccess("", false, clock()); err != nil {
		t.Fatal(err)
	}
	advance(4 * time.Minute)
	ticks <- clock()
	time.Sleep(15 * time.Millisecond)
	if _, ok := store.Get("sess-active"); !ok {
		t.Fatal("refreshed active session was erroneously reaped")
	}

	// Graceful stop exits and releases goroutine cleanly.
	store.StopReaper()
	store.StopReaper() // idempotent

	store.reaperMu.Lock()
	running := store.reaperRunning
	store.reaperMu.Unlock()
	if running {
		t.Fatal("reaper still marked running after StopReaper")
	}
	stopMu.Lock()
	totalStops := stopCalls
	stopMu.Unlock()
	if totalStops != 2 {
		t.Fatalf("expected both active and duplicate tickers stopped, got %d", totalStops)
	}

	deadline = time.Now().Add(500 * time.Millisecond)
	afterG := runtime.NumGoroutine()
	for afterG > baseG && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(5 * time.Millisecond)
		afterG = runtime.NumGoroutine()
	}
	if afterG > baseG {
		t.Fatalf("goroutine leak suspected after StopReaper: before=%d after=%d", baseG, afterG)
	}
}

func TestSessionReaperConcurrentAccessAndContextShutdown(t *testing.T) {
	store := NewStore(StoreOptions{MaxSessions: 256, TTL: 20 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	store.StartReaper(ctx, 5*time.Millisecond)

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				sid := fmt.Sprintf("sess-%d-%d", id, i)
				if s, err := store.GetOrCreate(sid); err == nil {
					_ = s.ValidateAccess("", false, time.Now())
				}
				if i%10 == 0 {
					_ = store.Count()
					_ = store.ListIDs()
				}
			}
		}(g)
	}
	wg.Wait()
	cancel()
	store.StopReaper()
}
