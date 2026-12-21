// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package approval_test

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func phase93Binding() approval.Binding {
	return approval.Binding{
		SessionID:  "sess-93",
		AgentID:    "agent-93",
		Transport:  "mcp_stdio",
		Action:     "tools/call:shell",
		Target:     "shell",
		ArgsDigest: approval.CanonicalPayloadDigest([]byte(`{"cmd":"ls"}`)),
		PolicyHash: "policy-v93",
	}
}

func TestPhase93ApprovalConcurrentSingleUse(t *testing.T) {
	t.Parallel()

	mgr, err := approval.New(config.Approvals{Enabled: true, TTLSeconds: 60, MaxPending: 64}, approval.Options{})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}
	bind := phase93Binding()
	pending, err := mgr.EvaluateAndConsume(bind, "", "needs review")
	if err != nil || pending.Record.ID == "" {
		t.Fatalf("pending approval failed: out=%+v err=%v", pending, err)
	}
	if _, err := mgr.Grant(pending.Record.ID, "secops", "ok"); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	const workers = 32
	var approved, replay atomic.Int64
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out, err := mgr.EvaluateAndConsume(bind, pending.Record.ID, "concurrent consume")
			if out.Approved {
				approved.Add(1)
				return
			}
			if errors.Is(err, approval.ErrReplay) && out.ReasonCode == blockreason.ApprovalReplay {
				replay.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if approved.Load() != 1 {
		t.Fatalf("expected exactly one concurrent approval winner, got %d", approved.Load())
	}
	if replay.Load() != workers-1 {
		t.Fatalf("expected %d replay rejections, got %d", workers-1, replay.Load())
	}
}

func TestPhase93ApprovalExactExpiryAndBindingSubstitution(t *testing.T) {
	t.Parallel()

	now := time.Unix(1800000000, 0).UTC()
	clock := func() time.Time { return now }
	mgr, err := approval.New(config.Approvals{Enabled: true, TTLSeconds: 30, MaxPending: 8}, approval.Options{Now: clock})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}
	bind := phase93Binding()
	pending, _ := mgr.EvaluateAndConsume(bind, "", "review")
	if _, err := mgr.Grant(pending.Record.ID, "secops", "ok"); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	// A binding that differs in one field must not consume or reuse the grant.
	mutations := map[string]func(*approval.Binding){
		"session":   func(b *approval.Binding) { b.SessionID = "other" },
		"agent":     func(b *approval.Binding) { b.AgentID = "other" },
		"transport": func(b *approval.Binding) { b.Transport = "mcp_http" },
		"action":    func(b *approval.Binding) { b.Action = "tools/call:write" },
		"target":    func(b *approval.Binding) { b.Target = "write" },
		"args": func(b *approval.Binding) {
			b.ArgsDigest = approval.CanonicalPayloadDigest([]byte(`{"cmd":"rm -rf /"}`))
		},
		"policy": func(b *approval.Binding) { b.PolicyHash = "policy-v94" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := bind
			mutate(&candidate)
			if out, err := mgr.EvaluateAndConsume(candidate, pending.Record.ID, ""); !errors.Is(err, approval.ErrMismatch) || out.Approved {
				t.Fatalf("substituted binding %s: out=%+v err=%v", name, out, err)
			}
		})
	}

	// Exact TTL boundary must reject.
	now = pending.Record.ExpiresAt
	if out, err := mgr.EvaluateAndConsume(bind, pending.Record.ID, ""); !errors.Is(err, approval.ErrExpired) || out.Approved {
		t.Fatalf("exact expiry boundary was accepted: out=%+v err=%v", out, err)
	}
}
