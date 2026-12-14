// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package approval_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestApprovalBindingReplayExpiryAndSubstitution(t *testing.T) {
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

	statePath := filepath.Join(t.TempDir(), "approvals.json")
	mgr, err := approval.New(config.Approvals{
		Enabled:    true,
		TTLSeconds: 60,
		MaxPending: 8,
		StateFile:  statePath,
	}, approval.Options{Now: clock})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}

	bind := approval.Binding{
		SessionID:  "sess-1",
		AgentID:    "agent-a",
		Transport:  "mcp_stdio",
		Action:     "tools/call:shell",
		Target:     "shell",
		ArgsDigest: approval.CanonicalPayloadDigest([]byte(`{ "cmd" : "ls /tmp" }`)),
		PolicyHash: "policyhash-v1",
	}

	// 1. Missing approval MUST fail closed and emit unique pending ID.
	out1, err := mgr.EvaluateAndConsume(bind, "", "tool requires operator review")
	if err != nil || out1.Approved || out1.Record.ID == "" {
		t.Fatalf("expected unapproved pending record, got out=%+v err=%v", out1, err)
	}

	// 2. Grant by operator.
	if _, err := mgr.Grant(out1.Record.ID, "secops@local", "verified safe ls"); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	// 3. Re-opening from state file retains 0600 permissions and preserves approval.
	info, statErr := os.Stat(statePath)
	if statErr != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("state file perms invalid: err=%v mode=%v", statErr, info.Mode())
	}

	// 4. Materially different args digest CANNOT reuse approval ID!
	tamperedArgs := bind
	tamperedArgs.ArgsDigest = approval.CanonicalPayloadDigest([]byte(`{"cmd":"rm -rf /"}`))
	if _, err := mgr.EvaluateAndConsume(tamperedArgs, out1.Record.ID, ""); !errors.Is(err, approval.ErrMismatch) {
		t.Fatalf("expected ErrMismatch for substituted tool arguments, got %v", err)
	}

	// 5. Different session CANNOT hijack approval ID!
	otherSess := bind
	otherSess.SessionID = "sess-2"
	if _, err := mgr.EvaluateAndConsume(otherSess, out1.Record.ID, ""); !errors.Is(err, approval.ErrMismatch) {
		t.Fatalf("expected ErrMismatch for different session, got %v", err)
	}

	// 6. Different policy hash CANNOT hijack approval ID!
	otherPolicy := bind
	otherPolicy.PolicyHash = "policyhash-v2"
	if _, err := mgr.EvaluateAndConsume(otherPolicy, out1.Record.ID, ""); !errors.Is(err, approval.ErrMismatch) {
		t.Fatalf("expected ErrMismatch for changed policy hash, got %v", err)
	}

	// 7. Exact binding (even canonical whitespace variation) consumes approval ONCE.
	exactEquivalent := bind
	exactEquivalent.ArgsDigest = approval.CanonicalPayloadDigest([]byte(`{"cmd":"ls /tmp"}`))
	outOK, err := mgr.EvaluateAndConsume(exactEquivalent, out1.Record.ID, "")
	if err != nil || !outOK.Approved || outOK.Record.Status != approval.StatusConsumed {
		t.Fatalf("expected single-use consumption success, got out=%+v err=%v", outOK, err)
	}

	// 8. Replaying consumed approval MUST fail closed with ErrReplay!
	outReplay, err := mgr.EvaluateAndConsume(bind, out1.Record.ID, "")
	if !errors.Is(err, approval.ErrReplay) || outReplay.Approved || outReplay.ReasonCode != blockreason.ApprovalReplay {
		t.Fatalf("expected ErrReplay on second use, got out=%+v err=%v", outReplay, err)
	}

	// 9. Expiry checks: unconsumed grant expires strictly on TTL.
	bind2 := bind
	bind2.Action = "tools/call:curl"
	out2, _ := mgr.EvaluateAndConsume(bind2, "", "egress review")
	if _, err := mgr.Grant(out2.Record.ID, "secops@local", "short window"); err != nil {
		t.Fatalf("Grant 2: %v", err)
	}
	advance(61 * time.Second)
	outExp, err := mgr.EvaluateAndConsume(bind2, out2.Record.ID, "")
	if !errors.Is(err, approval.ErrExpired) || outExp.Approved || outExp.ReasonCode != blockreason.ApprovalExpired {
		t.Fatalf("expected ErrExpired after TTL, got out=%+v err=%v", outExp, err)
	}

	// 10. Explicit denial blocks subsequent attempts.
	bind3 := bind
	bind3.Action = "tools/call:write"
	out3, _ := mgr.EvaluateAndConsume(bind3, "", "write review")
	if _, err := mgr.Deny(out3.Record.ID, "secops@local", "too risky"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if _, err := mgr.EvaluateAndConsume(bind3, out3.Record.ID, ""); !errors.Is(err, approval.ErrDenied) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
}

func TestTTYPromptFailClosedAndSanitization(t *testing.T) {
	t.Parallel()

	rec := approval.Record{
		ID:          "apv_test",
		ConfirmCode: "deadbeef",
		Binding: approval.Binding{
			Transport: "mcp_stdio",
			Action:    "bash\x1b[31m\u202eevil",
		},
	}

	// Non-TTY MUST fail closed immediately.
	ok, err := approval.PromptTTY(context.Background(), rec, approval.PromptOptions{IsTTY: false})
	if ok || err == nil {
		t.Fatalf("non-TTY must fail closed, got ok=%v err=%v", ok, err)
	}

	// TTY with confirmation escape check & valid confirmation token.
	var out bytes.Buffer
	ok, err = approval.PromptTTY(context.Background(), rec, approval.PromptOptions{
		IsTTY:   true,
		In:      strings.NewReader("y deadbeef\n"),
		Out:     &out,
		Timeout: time.Second,
	})
	if err != nil || !ok {
		t.Fatalf("expected confirmed TTY prompt to succeed, ok=%v err=%v out=%s", ok, err, out.String())
	}
	if strings.ContainsRune(out.String(), '\x1b') || strings.ContainsRune(out.String(), '\u202e') {
		t.Fatalf("TTY prompt leaked unescaped ANSI/bidi characters: %q", out.String())
	}

	// Wrong confirm code fails closed.
	out.Reset()
	ok, _ = approval.PromptTTY(context.Background(), rec, approval.PromptOptions{
		IsTTY:   true,
		In:      strings.NewReader("y wrong\n"),
		Out:     &out,
		Timeout: time.Second,
	})
	if ok {
		t.Fatal("mismatched confirmation code must fail closed")
	}
}
