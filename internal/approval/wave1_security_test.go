// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package approval

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func testHMACKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return key
}

func TestApprovalHMACIntegrityAndTamperDetection(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	statePath := filepath.Join(dir, "approvals.json")
	key := testHMACKey(t)

	mgr, err := New(config.Approvals{StateFile: statePath, TTLSeconds: 300, MaxPending: 10}, Options{StateHMACKey: key})
	if err != nil {
		t.Fatalf("New signed manager: %v", err)
	}
	b := Binding{SessionID: "sess-hmac", AgentID: "agent-1", Transport: "mcp", Action: "exec", Target: "sh"}
	out, err := mgr.EvaluateAndConsume(b, "", "needs review")
	if err != nil {
		t.Fatalf("EvaluateAndConsume: %v", err)
	}

	// Same-UID edit flipping pending -> approved MUST fail HMAC integrity verification!
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	tampered := strings.Replace(string(raw), `"status": "pending"`, `"status": "approved"`, 1)
	if err := os.WriteFile(statePath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered state: %v", err)
	}
	if _, err := mgr.EvaluateAndConsume(b, out.Record.ID, "tampered"); !errors.Is(err, ErrStateIntegrity) {
		t.Fatalf("expected ErrStateIntegrity on tampered approvals.json, got %v", err)
	}

	// Wrong HMAC key on restart also fails closed!
	otherKey := testHMACKey(t)
	if _, err := New(config.Approvals{StateFile: statePath, TTLSeconds: 300, MaxPending: 10}, Options{StateHMACKey: otherKey}); !errors.Is(err, ErrStateIntegrity) {
		t.Fatalf("expected ErrStateIntegrity with wrong HMAC key, got %v", err)
	}
}

func TestApprovalDualControlRequiresTwoDistinctApprovers(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	mgr, err := New(config.Approvals{TTLSeconds: 300, MaxPending: 10, RequireDualControl: true}, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New dual-control manager: %v", err)
	}
	b := Binding{SessionID: "sess-dual", AgentID: "agent-1", Transport: "mcp", Action: "delete", Target: "db"}
	out, err := mgr.EvaluateAndConsume(b, "", "dual approval needed")
	if err != nil {
		t.Fatalf("EvaluateAndConsume: %v", err)
	}

	rec1, err := mgr.Grant(out.Record.ID, "alice", "first sign-off")
	if err != nil {
		t.Fatalf("first Grant: %v", err)
	}
	if rec1.Status != StatusPending {
		t.Fatalf("expected StatusPending after first approver, got %q", rec1.Status)
	}
	// Same approver (case-insensitive) cannot supply the second approval.
	if _, err := mgr.Grant(out.Record.ID, "ALICE", "self approve"); !errors.Is(err, ErrSameApprover) {
		t.Fatalf("expected ErrSameApprover, got %v", err)
	}
	// Cannot consume while awaiting second approver.
	if res, _ := mgr.EvaluateAndConsume(b, out.Record.ID, "early"); res.Approved {
		t.Fatal("approval consumed before second distinct approver signed")
	}
	// Distinct second approver transitions to approved.
	rec2, err := mgr.Grant(out.Record.ID, "bob", "second sign-off")
	if err != nil {
		t.Fatalf("second Grant: %v", err)
	}
	if rec2.Status != StatusApproved || rec2.SecondApprover != "bob" {
		t.Fatalf("unexpected dual-control record: %+v", rec2)
	}
	res, err := mgr.EvaluateAndConsume(b, out.Record.ID, "execute")
	if err != nil || !res.Approved {
		t.Fatalf("expected consume to succeed after dual approval, got res=%+v err=%v", res, err)
	}
}
