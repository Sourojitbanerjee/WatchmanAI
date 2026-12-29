// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package containment

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

type captureEvidenceRecorder struct {
	mu      sync.Mutex
	targets []string
}

func (c *captureEvidenceRecorder) RecordDecision(_ context.Context, ev decision.EvidenceInput) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.targets = append(c.targets, ev.Target)
	return nil
}

func (c *captureEvidenceRecorder) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.targets))
	copy(out, c.targets)
	return out
}

func TestSessionRefExpiryUpgradeAndCleanup(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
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

	m := New(config.Defaults(), Options{Now: clock})
	rec, err := m.ContainSession("raw-secret-sess-id", TierSoft, "ops", "initial", time.Minute)
	if err != nil {
		t.Fatalf("ContainSession: %v", err)
	}
	if !strings.HasPrefix(rec.SessionRef, sessionRefPrefix) || len(rec.SessionRef) != sessionRefTotalLen {
		t.Fatalf("unexpected session_ref %q", rec.SessionRef)
	}
	if strings.Contains(rec.SessionRef, "raw-secret") {
		t.Fatal("session_ref leaked raw session ID")
	}

	// Escalating soft -> hard preserves the existing opaque session_ref handle.
	upgraded, err := m.ContainSession("raw-secret-sess-id", TierHard, "ops", "escalate", 2*time.Minute)
	if err != nil {
		t.Fatalf("upgrade ContainSession: %v", err)
	}
	if upgraded.SessionRef != rec.SessionRef {
		t.Fatalf("upgrade changed session_ref: got %q, want %q", upgraded.SessionRef, rec.SessionRef)
	}

	// Advance past expiry -> ReleaseSessionByRef fails safely with ErrSessionRefNotFound.
	advance(3 * time.Minute)
	released, err := m.ReleaseSessionByRef(rec.SessionRef, "ops", "late release")
	if released || !errors.Is(err, ErrSessionRefNotFound) {
		t.Fatalf("expired session_ref expected ErrSessionRefNotFound, got (%v, %v)", released, err)
	}
	m.mu.Lock()
	refCount := len(m.sessionRefs)
	m.mu.Unlock()
	if refCount != 0 {
		t.Fatalf("expected sessionRefs cleaned on expiry, got %d entries", refCount)
	}

	// Agent containment records must not populate session_ref.
	agentRec, err := m.ContainAgent("agent-x", TierSoft, "ops", "test", time.Minute)
	if err != nil {
		t.Fatalf("ContainAgent: %v", err)
	}
	if agentRec.SessionRef != "" {
		t.Fatalf("agent record must not have session_ref, got %q", agentRec.SessionRef)
	}

	// Invalid formats fail closed with ErrInvalidSessionRef.
	for _, bad := range []string{"", "sref_", "sref_ZZZZ" + strings.Repeat("0", 28), "raw-secret-sess-id", "sref_" + strings.Repeat("A", 32)} {
		if ok, err := m.ReleaseSessionByRef(bad, "ops", "bad"); ok || !errors.Is(err, ErrInvalidSessionRef) {
			t.Fatalf("ReleaseSessionByRef(%q) = (%v, %v), want (false, ErrInvalidSessionRef)", bad, ok, err)
		}
	}

	// Direct ReleaseSession also removes the session_ref mapping.
	r2, err := m.ContainSession("raw-sess-2", TierSoft, "ops", "direct", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !m.ReleaseSession("raw-sess-2", "ops", "manual") {
		t.Fatal("ReleaseSession returned false")
	}
	if ok, err := m.ReleaseSessionByRef(r2.SessionRef, "ops", "stale"); ok || !errors.Is(err, ErrSessionRefNotFound) {
		t.Fatalf("released session_ref expected ErrSessionRefNotFound, got (%v, %v)", ok, err)
	}
}

func TestPhase11ContainmentRedactTargetAndLifecycleLogs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		scope  string
		target string
		want   string
	}{
		{ScopeSession, "", ""},
		{ScopeSession, "   ", ""},
		{ScopeSession, "s1", "sess:[REDACTED]"},
		{ScopeSession, "tok99", "sess:[REDACTED]"},
		{ScopeSession, "1234567890", "sess:[REDACTED]"},
		{ScopeSession, "12345678901", "12345678..."},
		{ScopeSession, "sess-long-secret-token-abcdef", "sess-lon..."},
		{ScopeAgent, "agent-ops", "agent-ops"},
	}
	for _, tc := range cases {
		if got := redactTarget(tc.scope, tc.target); got != tc.want {
			t.Errorf("redactTarget(%q, %q) = %q, want %q", tc.scope, tc.target, got, tc.want)
		}
	}

	var mu sync.Mutex
	now := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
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

	var logBuf bytes.Buffer
	al, err := audit.New(audit.Options{Format: "json", Stream: &logBuf, IncludeAllowed: true, IncludeBlocked: true})
	if err != nil {
		t.Fatal(err)
	}
	evCap := &captureEvidenceRecorder{}
	mgr := New(config.Defaults(), Options{Audit: al, Evidence: evCap, Now: clock})

	shortID := "tok7"
	exact10ID := "1234567890"
	longID := "sess-long-secret-token-abcdef"

	rShort, err := mgr.ContainSession(shortID, TierSoft, "ops", "drill", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ContainSession(exact10ID, TierSoft, "ops", "drill", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ContainSession(longID, TierSoft, "ops", "drill", time.Minute); err != nil {
		t.Fatal(err)
	}

	// Internal containment enforcement must still match raw IDs.
	for _, raw := range []string{shortID, exact10ID, longID} {
		if res := mgr.Check(raw, "", "fetch", "GET", "https://example.com"); !res.Blocked {
			t.Fatalf("expected raw session %q contained", raw)
		}
	}

	// Release shortID via session_ref; expire exact10ID and longID.
	if ok, err := mgr.ReleaseSessionByRef(rShort.SessionRef, "ops", "done"); err != nil || !ok {
		t.Fatalf("ReleaseSessionByRef: ok=%v err=%v", ok, err)
	}
	advance(2 * time.Minute)
	_ = mgr.List()

	auditOut := logBuf.String()
	evTargets := strings.Join(evCap.snapshot(), "\n")
	for _, raw := range []string{shortID, exact10ID, longID} {
		if strings.Contains(auditOut, raw) {
			t.Fatalf("raw session ID %q leaked into containment audit log:\n%s", raw, auditOut)
		}
		if strings.Contains(evTargets, raw) {
			t.Fatalf("raw session ID %q leaked into containment evidence targets:\n%s", raw, evTargets)
		}
	}
	if !strings.Contains(auditOut, "session:sess:[REDACTED]") {
		t.Fatalf("expected masked short target in audit log, got:\n%s", auditOut)
	}
	if !strings.Contains(evTargets, "session:sess:[REDACTED]") {
		t.Fatalf("expected masked short target in evidence targets, got:\n%s", evTargets)
	}
}
