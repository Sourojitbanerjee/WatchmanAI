// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

func phase86ProxyConfig() *config.Config {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.RequestPolicy = &config.RequestPolicy{
		Enabled: true,
		Rules: []config.RequestPolicyRule{
			{Name: "block-admin", Action: config.ActionBlock, Route: config.RequestPolicyRoute{Hosts: []string{"api.example.com"}, Methods: []string{"GET"}, PathPrefix: "/admin"}},
		},
	}
	return cfg
}

func TestPhase86ProxyUpdateConfigAtomicAndRollback(t *testing.T) {
	t.Parallel()

	cfg := phase86ProxyConfig()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, sc, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	oldHash := p.effectiveConfig().CanonicalPolicyHash()

	// Invalid config leaves active policy, matcher, and scanner unchanged.
	bad := cfg.Clone()
	bad.RequestPolicy.Rules = append(bad.RequestPolicy.Rules, config.RequestPolicyRule{
		Name: "duplicate", Action: config.ActionBlock, Route: config.RequestPolicyRoute{Hosts: []string{"api.example.com"}, Methods: []string{"GET"}, PathPrefix: "/admin"},
	})
	if err := p.UpdateConfig(bad, nil); err == nil {
		t.Fatal("invalid duplicate policy candidate must be rejected")
	}
	if p.effectiveConfig().CanonicalPolicyHash() != oldHash || p.ReqPolicy() == nil || p.scanner() != sc {
		t.Fatal("invalid update changed active proxy policy/scanner")
	}

	// Valid update swaps config and matcher together.
	next := cfg.Clone()
	next.RequestPolicy.Rules[0].Route.PathPrefix = "/ops"
	if err := p.UpdateConfig(next, nil); err != nil {
		t.Fatalf("UpdateConfig valid: %v", err)
	}
	dec := p.ReqPolicy().Evaluate("api.example.com", "GET", "/ops/status", nil, nil, "fetch")
	if dec.Verdict != decision.VerdictBlock {
		t.Fatalf("new request policy not active: %+v", dec)
	}
	if p.effectiveConfig().CanonicalPolicyHash() != next.CanonicalPolicyHash() {
		t.Fatal("proxy config hash not updated")
	}
	if p.Engine == nil || p.Engine.Config().CanonicalPolicyHash() != next.CanonicalPolicyHash() {
		t.Fatal("engine policy not updated together with proxy policy")
	}

	// Partial engine reload failure must leave proxy policy and scanner untouched.
	partial := next.Clone()
	partial.DLP.MinEnvSecretLength = 32
	partial.Approvals.RequirePolicyMatch = ptrFalse()
	scPartial := scanner.MustNew(partial)
	t.Cleanup(scPartial.Close)
	if err := p.UpdateConfig(partial, scPartial); err == nil {
		t.Fatal("partial reload rejected by approvals must fail")
	}
	if p.effectiveConfig().CanonicalPolicyHash() != next.CanonicalPolicyHash() {
		t.Fatal("failed partial reload changed proxy config")
	}
	if p.Engine.Config().CanonicalPolicyHash() != next.CanonicalPolicyHash() {
		t.Fatal("failed partial reload changed engine config")
	}
	if p.scanner() != sc {
		t.Fatal("failed partial reload swapped proxy scanner")
	}

	// Concurrent reloads and request handling remain race-free and consistent.
	altA := phase86ProxyConfig()
	altB := phase86ProxyConfig()
	altB.RequestPolicy.Rules[0].Action = config.ActionWarn
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 20 {
				cand := altA
				if (g+i)%2 == 1 {
					cand = altB
				}
				if err := p.UpdateConfig(cand.Clone(), nil); err != nil {
					t.Errorf("concurrent UpdateConfig: %v", err)
					return
				}
				_ = p.ReqPolicy().Evaluate("api.example.com", "GET", "/admin/x", nil, nil, "fetch")
				_ = p.effectiveConfig().CanonicalPolicyHash()
				req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, req)
			}
		}(g)
	}
	wg.Wait()
}

func ptrFalse() *bool {
	v := false
	return &v
}

var _ = context.Background
