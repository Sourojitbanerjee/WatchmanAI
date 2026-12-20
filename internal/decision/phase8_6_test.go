// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package decision_test

import (
	"context"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/reqpolicy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

func TestPhase86CombineStrictestDeterministicAndFailClosed(t *testing.T) {
	t.Parallel()

	allow := decision.Allow("fetch", "url")
	warn := decision.Warn("fetch", "url", blockreason.DLPMatch, "warn")
	ask := decision.RequireApproval("fetch", "url", "ask")
	block := decision.Block("fetch", "url", blockreason.RequestPolicy, "block")
	contain := decision.Contain("fetch", "url", "hard", "contain")
	kill := decision.KillSwitch("fetch", "url", "api", "kill")

	ordered := []decision.Decision{allow, warn, ask, block, contain, kill}
	expected := []decision.Verdict{
		decision.VerdictAllow,
		decision.VerdictWarn,
		decision.VerdictRequireApproval,
		decision.VerdictBlock,
		decision.VerdictContain,
		decision.VerdictKillSwitch,
	}
	// Every permutation of the same decision set must produce the same strictest verdict.
	perms := [][]int{
		{0, 1, 2, 3, 4, 5},
		{5, 4, 3, 2, 1, 0},
		{3, 5, 0, 2, 4, 1},
		{1, 3, 5, 0, 4, 2},
	}
	for _, perm := range perms {
		var subset []decision.Decision
		for _, idx := range perm {
			subset = append(subset, ordered[idx])
		}
		got := decision.Combine(subset...)
		if got.Verdict != decision.VerdictKillSwitch || got.Allowed {
			t.Fatalf("permutation %v: got %+v, want KILL_SWITCH denied", perm, got)
		}
		for n := range expected {
			var prefix []decision.Decision
			for _, idx := range perm {
				if idx <= n {
					prefix = append(prefix, ordered[idx])
				}
			}
			if len(prefix) == 0 {
				continue
			}
			res := decision.Combine(prefix...)
			if res.Verdict != expected[n] {
				t.Fatalf("permutation %v prefix <=%d: got %s, want %s", perm, n, res.Verdict, expected[n])
			}
		}
	}

	// Forged/unknown verdicts and contradictory ALLOW decisions must fail closed.
	forged := []decision.Decision{
		{Verdict: decision.Verdict("BOGUS"), Allowed: true},
		{Verdict: decision.VerdictAllow, Allowed: false},
		{Verdict: decision.VerdictWarn, Allowed: false},
		{Verdict: decision.VerdictBlock, Allowed: true},
	}
	for i, d := range forged {
		got := decision.Combine(d)
		if got.Allowed || got.Verdict != decision.VerdictBlock {
			t.Fatalf("forged decision %d: got %+v, want BLOCK denied", i, got)
		}
	}

	ba := decision.BoundaryAdapter{}
	if got, _ := ba.Apply(context.Background(), decision.Decision{Verdict: decision.Verdict("BOGUS"), Allowed: true}); got.Allowed || got.Verdict != decision.VerdictBlock {
		t.Fatalf("BoundaryAdapter must fail closed on unknown verdict, got %+v", got)
	}
}

func TestPhase86UnknownResponseActionFailsClosed(t *testing.T) {
	t.Parallel()

	res := scanner.ResponseScanResult{Clean: false, Matches: []scanner.ResponseMatch{{PatternName: "test"}}}
	if got := decision.FromResponseScan(res, "bogus_action", "test", "fetch"); got.Allowed || got.Verdict != decision.VerdictBlock {
		t.Fatalf("unknown response action must fail closed, got %+v", got)
	}
}

func TestPhase86RequestPolicyPrecedenceDeterministic(t *testing.T) {
	t.Parallel()

	cfg := &config.RequestPolicy{
		Enabled: true,
		Rules: []config.RequestPolicyRule{
			{Name: "block-admin", Action: config.ActionBlock, Route: config.RequestPolicyRoute{Hosts: []string{"api.example.com"}, Methods: []string{"POST"}, PathPrefix: "/admin"}},
			{Name: "warn-admin", Action: config.ActionWarn, Route: config.RequestPolicyRoute{Hosts: []string{"api.example.com"}, PathPrefix: "/admin"}},
			{Name: "allow-all", Action: config.ActionAllow, Route: config.RequestPolicyRoute{Hosts: []string{"api.example.com"}}},
		},
	}
	m, err := reqpolicy.NewMatcher(cfg)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	for i := range 40 {
		got := m.Evaluate("api.example.com", "POST", "/admin/users", nil, nil, "fetch")
		if got.Verdict != decision.VerdictBlock || got.Allowed {
			t.Fatalf("iteration %d: first-match BLOCK rule must win deterministically, got %+v", i, got)
		}
	}
	if _, err := reqpolicy.NewMatcher(&config.RequestPolicy{Enabled: true, Rules: []config.RequestPolicyRule{{Name: "bad", Action: "unknown", Route: config.RequestPolicyRoute{Hosts: []string{"example.com"}}}}}); err == nil {
		t.Fatal("invalid request_policy action must fail matcher compilation")
	}
}
