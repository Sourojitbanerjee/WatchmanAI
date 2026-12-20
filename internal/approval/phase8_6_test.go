// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package approval_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestPhase86ApprovalPolicyChangeInvalidatesStaleGrants(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "approvals.json")
	var logBuf bytes.Buffer
	al, err := audit.New(audit.Options{Format: "json", Stream: &logBuf, IncludeAllowed: true, IncludeBlocked: true})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	cfg := config.Approvals{
		Enabled:            true,
		TTLSeconds:         60,
		MaxPending:         8,
		StateFile:          statePath,
		RequirePolicyMatch: boolPtr(true),
	}
	mgr, err := approval.New(cfg, approval.Options{Audit: al})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}
	bind := approval.Binding{
		SessionID: "sess-86", AgentID: "agent-86", Transport: "mcp_stdio",
		Action: "tools/call:shell", Target: "shell", ArgsDigest: "digest", PolicyHash: "old-hash",
	}
	out, err := mgr.EvaluateAndConsume(bind, "", "needs review")
	if err != nil || out.Record.ID == "" {
		t.Fatalf("pending approval failed: out=%+v err=%v", out, err)
	}
	if _, err := mgr.Grant(out.Record.ID, "ops", "ok"); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	if err := mgr.UpdateConfig(cfg, true, "new-hash", "policy update"); err != nil {
		t.Fatalf("UpdateConfig policy change: %v", err)
	}
	rec, ok := mgr.Get(out.Record.ID)
	if !ok || rec.Status != approval.StatusExpired {
		t.Fatalf("expected stale approval expired after policy update, got ok=%v rec=%+v", ok, rec)
	}

	// Reopening from disk preserves the durable expiration (no resurrection).
	reopened, err := approval.New(cfg, approval.Options{Audit: al})
	if err != nil {
		t.Fatalf("approval.New reopen: %v", err)
	}
	rec, ok = reopened.Get(out.Record.ID)
	if !ok || rec.Status != approval.StatusExpired {
		t.Fatalf("persisted stale approval must remain expired, got ok=%v rec=%+v", ok, rec)
	}
	if !strings.Contains(logBuf.String(), "approval_policy_invalidated") {
		t.Fatalf("expected approval_policy_invalidated audit event, got %s", logBuf.String())
	}

	// Live reload cannot disable policy binding or move the state file.
	weak := cfg
	weak.RequirePolicyMatch = boolPtr(false)
	if err := mgr.UpdateConfig(weak, false, "new-hash", "weaken"); err == nil {
		t.Fatal("live reload must reject disabling approvals.require_policy_match")
	}
	moved := cfg
	moved.StateFile = filepath.Join(t.TempDir(), "other.json")
	if err := mgr.UpdateConfig(moved, false, "new-hash", "move"); err == nil {
		t.Fatal("live reload must reject changing approvals.state_file")
	}
}

func boolPtr(v bool) *bool { return &v }
