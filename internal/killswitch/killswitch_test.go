// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package killswitch_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
)

func TestMultiScopeKillSwitchPrecedenceAndRecovery(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	al, err := audit.New(audit.Options{Format: "json", Stream: &logBuf})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}

	sentinelPath := filepath.Join(t.TempDir(), "kill.sentinel")
	cfg := config.Defaults()
	cfg.KillSwitch.SentinelFile = sentinelPath

	ctrl := killswitch.New(cfg, killswitch.Options{Audit: al})
	if ctrl.IsActive() {
		t.Fatal("fresh kill switch must be inactive")
	}

	// Track active connection handles across agent/session scopes.
	var closedA, closedB atomic.Bool
	idA := ctrl.ConnRegistry().Register("sess-a-1234567890", "agent-alpha", func() { closedA.Store(true) })
	idB := ctrl.ConnRegistry().Register("sess-b-1234567890", "agent-beta", func() { closedB.Store(true) })
	defer ctrl.ConnRegistry().Unregister(idA)
	defer ctrl.ConnRegistry().Unregister(idB)

	// Per-agent kill switch immediately closes agent-alpha handle and denies across sessions,
	// while leaving unrelated agent-beta active.
	closed, err := ctrl.KillAgent("agent-alpha", "ops@local", "compromised agent")
	if err != nil || closed != 1 {
		t.Fatalf("KillAgent closed=%d err=%v, want 1", closed, err)
	}
	if !closedA.Load() || closedB.Load() {
		t.Fatalf("expected only agent-alpha closed: A=%v B=%v", closedA.Load(), closedB.Load())
	}
	if d := ctrl.Evaluate("sess-other", "agent-alpha"); !d.Active || d.Source != killswitch.SourceAgent {
		t.Fatalf("expected agent kill across sessions, got %+v", d)
	}
	if d := ctrl.Evaluate("sess-b-1234567890", "agent-beta"); d.Active {
		t.Fatalf("unrelated agent/session should remain allowed, got %+v", d)
	}

	// Independent global sentinel source + API source remain layered cleanly.
	if err := os.WriteFile(sentinelPath, []byte("halt\n"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	ctrl.SetAPI(true, "admin", "incident-1")
	if d := ctrl.Evaluate("sess-b-1234567890", "agent-beta"); !d.Active || d.Source != killswitch.SourceAPI {
		t.Fatalf("expected API global precedence, got %+v", d)
	}

	// Releasing API must NOT disable sentinel file; removing sentinel recovers global!
	ctrl.SetAPI(false, "admin", "api cleared")
	if d := ctrl.Evaluate("sess-b-1234567890", "agent-beta"); !d.Active || d.Source != killswitch.SourceSentinel {
		t.Fatalf("sentinel source must remain active after API clear, got %+v", d)
	}
	if err := os.Remove(sentinelPath); err != nil {
		t.Fatalf("remove sentinel: %v", err)
	}
	if d := ctrl.Evaluate("sess-b-1234567890", "agent-beta"); d.Active {
		t.Fatalf("expected recovery after both API and sentinel cleared, got %+v", d)
	}

	// Releasing agent-alpha restores agent-alpha cleanly.
	if !ctrl.ReleaseAgent("agent-alpha", "ops@local", "remediated") {
		t.Fatal("expected ReleaseAgent true")
	}
	if d := ctrl.Evaluate("sess-other", "agent-alpha"); d.Active {
		t.Fatalf("expected agent-alpha recovered, got %+v", d)
	}

	out := logBuf.String()
	if !strings.Contains(out, "killswitch_activate") || !strings.Contains(out, "killswitch_deactivate") {
		t.Fatalf("expected killswitch audit logs, got:\n%s", out)
	}
}

func TestHTTPExemptionDoesNotBypassProxiedRequestsOrScopedKill(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.KillSwitch.Enabled = true
	cfg.KillSwitch.AllowlistCIDRs = []string{"127.0.0.1/32"}
	ctrl := killswitch.New(cfg, killswitch.Options{})

	// Direct health check exempt, proxied http://victim/healthz NEVER exempt even without allowlist.
	cfg2 := config.Defaults()
	cfg2.KillSwitch.Enabled = true
	ctrlNoCIDR := killswitch.New(cfg2, killswitch.Options{})

	directHealth := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	if d := ctrlNoCIDR.IsActiveHTTP(directHealth, "", ""); d.Active {
		t.Fatal("direct /healthz should be exempt by default")
	}
	proxiedHealth := httptest.NewRequest(http.MethodGet, "http://victim.example/healthz", nil)
	if d := ctrlNoCIDR.IsActiveHTTP(proxiedHealth, "", ""); !d.Active {
		t.Fatal("proxied http://victim.example/healthz MUST NOT bypass kill switch via health exemption")
	}
	connectReq := httptest.NewRequest(http.MethodConnect, "https://victim.example:443", nil)
	connectReq.URL.Host = "victim.example:443"
	if d := ctrlNoCIDR.IsActiveHTTP(connectReq, "", ""); !d.Active {
		t.Fatal("CONNECT tunnel must be blocked by kill switch")
	}

	// Scoped session kill is NEVER bypassed even by AllowlistCIDRs.
	cfg3 := config.Defaults()
	cfg3.KillSwitch.AllowlistCIDRs = []string{"127.0.0.1/32"}
	ctrlScoped := killswitch.New(cfg3, killswitch.Options{})
	if _, err := ctrlScoped.KillSession("sess-locked-1234", "ops", "bad session"); err != nil {
		t.Fatalf("KillSession: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://api.openai.com/v1/models", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	if d := ctrlScoped.IsActiveHTTP(req, "sess-locked-1234", ""); !d.Active || d.Source != killswitch.SourceSession {
		t.Fatalf("allowlisted IP must not bypass explicit scoped session kill, got %+v", d)
	}

	// Separate admin port suppresses /api/v1/* exemption on main port.
	ctrlNoCIDR.SetSeparateAPIPort(true)
	apiReq := httptest.NewRequest(http.MethodGet, "/api/v1/killswitch/status", nil)
	if d := ctrlNoCIDR.IsActiveHTTP(apiReq, "", ""); !d.Active {
		t.Fatal("separate admin port must prevent /api/v1/* exemption on main listener")
	}
	_ = ctrl
}

func TestDeferredGenerationGateAndBoundedCapacity(t *testing.T) {
	t.Parallel()

	ctrl := killswitch.New(config.Defaults(), killswitch.Options{MaxScopedKills: 2})
	gen := ctrl.DeferredGeneration()
	ctrl.SetAPI(true, "admin", "lock")
	if _, ok := ctrl.ClaimDeferredSendAt(gen, "", ""); ok {
		t.Fatal("stale deferred generation after activation must be denied")
	}
	ctrl.SetAPI(false, "admin", "unlock")
	freshGen := ctrl.DeferredGeneration()
	rel, ok := ctrl.ClaimDeferredSendAt(freshGen, "", "")
	if !ok {
		t.Fatal("fresh deferred claim should succeed after recovery")
	}
	if ctrl.DeferredInFlight() != 1 {
		t.Fatalf("DeferredInFlight = %d, want 1", ctrl.DeferredInFlight())
	}
	rel()

	// Capacity bound fails closed without silent eviction.
	if _, err := ctrl.KillAgent("a1", "ops", "1"); err != nil {
		t.Fatalf("KillAgent a1: %v", err)
	}
	if _, err := ctrl.KillAgent("a2", "ops", "2"); err != nil {
		t.Fatalf("KillAgent a2: %v", err)
	}
	if _, err := ctrl.KillAgent("a3", "ops", "3"); err != killswitch.ErrCapacity {
		t.Fatalf("expected ErrCapacity on 3rd agent kill, got %v", err)
	}
}
