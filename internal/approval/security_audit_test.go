// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package approval

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestApprovalFailClosedOnCorruptStateFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	statePath := filepath.Join(dir, "approvals.json")
	mgr, err := New(config.Approvals{
		StateFile:  statePath,
		TTLSeconds: 60,
		MaxPending: 16,
	}, Options{})
	if err != nil {
		t.Fatalf("New approval manager: %v", err)
	}

	binding := Binding{
		SessionID: "sess-1234567890",
		AgentID:   "agent-1",
		Transport: "mcp",
		Action:    "tools/call:exec",
		Target:    "exec",
	}
	out, err := mgr.EvaluateAndConsume(binding, "", "needs operator review")
	if err != nil || out.Record.ID == "" {
		t.Fatalf("expected pending approval, got out=%+v err=%v", out, err)
	}

	// Corrupt the backing state file; operations must fail closed instead of
	// falling back to stale in-memory state.
	if err := os.WriteFile(statePath, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("corrupt state file: %v", err)
	}
	if _, err := mgr.EvaluateAndConsume(binding, out.Record.ID, "retry"); err == nil {
		t.Fatal("expected EvaluateAndConsume to fail closed on corrupt state file")
	}
	if _, err := mgr.Grant(out.Record.ID, "op@local", "ok"); err == nil {
		t.Fatal("expected Grant to fail closed on corrupt state file")
	}
	if _, err := mgr.Deny(out.Record.ID, "op@local", "no"); err == nil {
		t.Fatal("expected Deny to fail closed on corrupt state file")
	}
	if _, ok := mgr.Get(out.Record.ID); ok {
		t.Fatal("expected Get to fail closed on corrupt state file")
	}
	if got := mgr.List(""); got != nil {
		t.Fatalf("expected List to return nil on corrupt state file, got %v", got)
	}
}

func TestApprovalDenyRejectsDeniedAndExpiredAndRollsBackOnSaveError(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	statePath := filepath.Join(dir, "approvals.json")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	mgr, err := New(config.Approvals{
		StateFile:  statePath,
		TTLSeconds: 60,
		MaxPending: 16,
	}, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New approval manager: %v", err)
	}

	b1 := Binding{SessionID: "sess-a", AgentID: "agent-1", Action: "delete", Target: "t1"}
	out1, err := mgr.EvaluateAndConsume(b1, "", "risky delete")
	if err != nil {
		t.Fatalf("create b1: %v", err)
	}
	if _, err := mgr.Deny(out1.Record.ID, "secops-1", "initial deny"); err != nil {
		t.Fatalf("initial Deny: %v", err)
	}
	if _, err := mgr.Deny(out1.Record.ID, "attacker", "overwrite audit"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied on repeat Deny, got %v", err)
	}

	b2 := Binding{SessionID: "sess-b", AgentID: "agent-1", Action: "write", Target: "t2"}
	out2, err := mgr.EvaluateAndConsume(b2, "", "needs review")
	if err != nil {
		t.Fatalf("create b2: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := mgr.Deny(out2.Record.ID, "secops-2", "late deny"); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired denying expired record, got %v", err)
	}

	// Simulate persistence failure when granting a fresh pending record and
	// ensure in-memory status is rolled back to pending.
	b3 := Binding{SessionID: "sess-c", AgentID: "agent-1", Action: "exec", Target: "t3"}
	out3, err := mgr.EvaluateAndConsume(b3, "", "needs review")
	if err != nil {
		t.Fatalf("create b3: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod dir read-only: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if _, err := mgr.Grant(out3.Record.ID, "secops-3", "approve"); err != nil {
		// Expected on non-root systems where 0500 blocks temp-file creation.
		mgr.mu.Lock()
		status := mgr.records[out3.Record.ID].Status
		approver := mgr.records[out3.Record.ID].Approver
		mgr.mu.Unlock()
		if status != StatusPending || approver != "" {
			t.Fatalf("in-memory state leaked after save error: status=%q approver=%q", status, approver)
		}
	}
}
