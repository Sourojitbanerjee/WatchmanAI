// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package containment_test

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/containment"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

func TestContainmentLifecycleExpiryIsolationAndCrossTransport(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000000, 0).UTC()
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

	conns := killswitch.NewConnRegistry()
	var sessClosed, otherClosed atomic.Bool
	id1 := conns.Register("sess-a-123456", "agent-1", func() { sessClosed.Store(true) })
	id2 := conns.Register("sess-b-123456", "agent-2", func() { otherClosed.Store(true) })
	defer conns.Unregister(id1)
	defer conns.Unregister(id2)

	cfg := config.Defaults()
	cfg.Containment.Enabled = true
	cfg.Containment.MaxContained = 2

	mgr := containment.New(cfg, containment.Options{
		ConnRegistry: conns,
		Now:          clock,
	})

	// Soft containment on session A blocks tool calls and HTTP egress across transports,
	// allows initialize, and does NOT touch unrelated session B.
	if _, err := mgr.ContainSession("sess-a-123456", containment.TierSoft, "ops", "suspicious behavior", 2*time.Minute); err != nil {
		t.Fatalf("ContainSession soft: %v", err)
	}
	if res := mgr.Check("sess-a-123456", "agent-1", "mcp_stdio", "tools/call", "bash"); !res.Blocked {
		t.Fatal("soft containment must block tools/call on mcp_stdio")
	}
	if res := mgr.Check("sess-a-123456", "agent-1", "fetch", "GET", "https://example.com"); !res.Blocked {
		t.Fatal("soft containment must block external fetch across transport")
	}
	if res := mgr.Check("sess-a-123456", "agent-1", "mcp_stdio", "initialize", ""); res.Blocked {
		t.Fatalf("soft containment should permit initialize handshake, got %+v", res)
	}
	if res := mgr.Check("sess-b-123456", "agent-2", "fetch", "GET", "https://example.com"); res.Blocked {
		t.Fatalf("session B must stay isolated, got %+v", res)
	}

	// Hard containment closes tracked connection handle and blocks all ops.
	if _, err := mgr.ContainSession("sess-a-123456", containment.TierHard, "ops", "exfil detected", time.Minute); err != nil {
		t.Fatalf("ContainSession hard: %v", err)
	}
	if !sessClosed.Load() || otherClosed.Load() {
		t.Fatalf("expected only session A handle closed: A=%v B=%v", sessClosed.Load(), otherClosed.Load())
	}
	if res := mgr.Check("sess-a-123456", "agent-1", "mcp_http", "initialize", ""); !res.Blocked || res.Tier != containment.TierHard {
		t.Fatalf("hard containment must block all operations, got %+v", res)
	}

	// Automatic expiry after duration releases session cleanly.
	advance(65 * time.Second)
	if res := mgr.Check("sess-a-123456", "agent-1", "fetch", "GET", "https://example.com"); res.Blocked {
		t.Fatalf("expected automatic containment expiry, got %+v", res)
	}

	// Capacity enforcement prevents silent eviction of active containment.
	if _, err := mgr.ContainAgent("agent-x", containment.TierSoft, "ops", "1", 5*time.Minute); err != nil {
		t.Fatalf("ContainAgent 1: %v", err)
	}
	if _, err := mgr.ContainAgent("agent-y", containment.TierSoft, "ops", "2", 5*time.Minute); err != nil {
		t.Fatalf("ContainAgent 2: %v", err)
	}
	if _, err := mgr.ContainAgent("agent-z", containment.TierSoft, "ops", "3", 5*time.Minute); err != containment.ErrCapacity {
		t.Fatalf("expected ErrCapacity on 3rd active containment, got %v", err)
	}

	// Manual release recovers agent-x without touching agent-y.
	if !mgr.ReleaseAgent("agent-x", "ops", "cleared") {
		t.Fatal("ReleaseAgent agent-x failed")
	}
	if res := mgr.Check("any-sess", "agent-x", "connect", "CONNECT", "api.openai.com:443"); res.Blocked {
		t.Fatal("agent-x should be clear after manual release")
	}
	if res := mgr.Check("any-sess", "agent-y", "connect", "CONNECT", "api.openai.com:443"); !res.Blocked {
		t.Fatal("agent-y must remain contained across all sessions/transports")
	}
}

func TestAdaptiveAirlockEscalation(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.Airlock.Enabled = true
	cfg.AdaptiveEnforcement.Enabled = true
	mgr := containment.New(cfg, containment.Options{})

	st := session.NewStore(session.StoreOptions{})
	s, err := st.GetOrCreate("sess-adaptive-123456")
	if err != nil {
		t.Fatalf("GetOrCreate: %v", err)
	}

	// Duplicate fingerprint must not artificially inflate escalation.
	mgr.RecordBlockSignal(s, "agent-1", "fp-1", config.SeverityHigh, "first block")
	mgr.RecordBlockSignal(s, "agent-1", "fp-1", config.SeverityHigh, "duplicate block")
	if s.EscalationLevel() != 1 {
		t.Fatalf("duplicate block should not escalate past 1, got %d", s.EscalationLevel())
	}

	// Second distinct critical finding triggers hard containment!
	contained, tier := mgr.RecordBlockSignal(s, "agent-1", "fp-2", config.SeverityCritical, "critical secret")
	if !contained || tier != containment.TierHard {
		t.Fatalf("expected hard containment on critical signal, got contained=%v tier=%q", contained, tier)
	}
	if res := mgr.Check("sess-adaptive-123456", "", "websocket", "WS", "wss://evil.example"); !res.Blocked {
		t.Fatal("airlock-contained session must block websocket traffic")
	}
}
