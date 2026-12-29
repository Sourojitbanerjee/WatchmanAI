// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestAdminRBACIdentityHostOriginAndSrefOnly(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.KillSwitch.Principals = []config.APIPrincipal{
		{Name: "viewer-1", Role: config.RoleViewer, Token: "tok-viewer-0001"},
		{Name: "ops-1", Role: config.RoleOperator, Token: "tok-operator-0001"},
		{Name: "apr-1", Role: config.RoleApprover, Token: "tok-approver-0001"},
		{Name: "apr-2", Role: config.RoleApprover, Token: "tok-approver-0002"},
		{Name: "admin-1", Role: config.RoleAdmin, Token: "tok-admin-0001"},
	}
	cfg.KillSwitch.AllowedHosts = []string{"127.0.0.1", "admin.local"}
	cfg.KillSwitch.AllowedOrigins = []string{"https://console.local"}
	cfg.Containment.Enabled = true
	cfg.Containment.SessionRefOnlyRelease = true
	cfg.Approvals.Enabled = true
	cfg.Approvals.RequireDualControl = true

	eng, err := New(cfg, Options{})
	if err != nil {
		t.Fatalf("New engine: %v", err)
	}
	defer func() { _ = eng.Close() }()
	h := NewAdminHandler(eng)

	send := func(method, path, host, origin, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Host & Origin checks
	if r := send(http.MethodGet, "/api/v1/killswitch/status", "evil.example", "", "tok-viewer-0001", ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 disallowed Host, got %d", r.Code)
	}
	if r := send(http.MethodGet, "/api/v1/killswitch/status", "127.0.0.1:8080", "https://evil.example", "tok-viewer-0001", ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 disallowed Origin, got %d", r.Code)
	}
	if r := send(http.MethodGet, "/api/v1/killswitch/status", "127.0.0.1:8080", "https://console.local", "tok-viewer-0001", ""); r.Code != http.StatusOK {
		t.Fatalf("expected 200 allowed Host+Origin, got %d (%s)", r.Code, r.Body.String())
	}

	// RBAC boundaries
	if r := send(http.MethodPost, "/api/v1/killswitch", "127.0.0.1", "", "tok-viewer-0001", `{"active":true}`); r.Code != http.StatusForbidden {
		t.Fatalf("viewer must not toggle killswitch, got %d", r.Code)
	}
	if r := send(http.MethodPost, "/api/v1/approvals/apv_x/approve", "127.0.0.1", "", "tok-operator-0001", `{}`); r.Code != http.StatusForbidden {
		t.Fatalf("operator must not approve, got %d", r.Code)
	}

	// Spoofed actor rejected in principals mode
	if r := send(http.MethodPost, "/api/v1/killswitch", "127.0.0.1", "", "tok-operator-0001", `{"active":true,"actor":"ceo@corp.com"}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 spoofed actor, got %d", r.Code)
	}
	if r := send(http.MethodPost, "/api/v1/killswitch", "127.0.0.1", "", "tok-operator-0001", `{"active":false}`); r.Code != http.StatusOK {
		t.Fatalf("expected 200 operator killswitch with server-derived actor, got %d (%s)", r.Code, r.Body.String())
	}

	// SessionRefOnlyRelease blocks raw target release over HTTP
	_, err = eng.Containment.ContainSession("sess-sref-only-12345", "hard", "ops-1", "test", 0)
	if err != nil {
		t.Fatalf("ContainSession: %v", err)
	}
	if r := send(http.MethodPost, "/api/v1/containment/release", "127.0.0.1", "", "tok-operator-0001", `{"scope":"session","target":"sess-sref-only-12345"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when session_ref_only_release rejects raw target, got %d", r.Code)
	}

	// Dual-control over HTTP with two distinct approvers
	b := approval.Binding{SessionID: "sess-dual-http", AgentID: "agent-1", Transport: "mcp", Action: "exec", Target: "sh"}
	out, err := eng.Approvals.EvaluateAndConsume(b, "", "dual test")
	if err != nil {
		t.Fatalf("EvaluateAndConsume: %v", err)
	}
	if r := send(http.MethodPost, "/api/v1/approvals/"+out.Record.ID+"/approve", "127.0.0.1", "", "tok-approver-0001", `{"approver":"apr-2"}`); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 spoofed approver, got %d", r.Code)
	}
	if r := send(http.MethodPost, "/api/v1/approvals/"+out.Record.ID+"/approve", "127.0.0.1", "", "tok-approver-0001", `{}`); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"status":"pending"`) || !strings.Contains(r.Body.String(), `"approver":"apr-1"`) {
		t.Fatalf("unexpected first approval response: %d %s", r.Code, r.Body.String())
	}
	if r := send(http.MethodPost, "/api/v1/approvals/"+out.Record.ID+"/approve", "127.0.0.1", "", "tok-approver-0001", `{}`); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 same approver dual-control, got %d", r.Code)
	}
	if r := send(http.MethodPost, "/api/v1/approvals/"+out.Record.ID+"/approve", "127.0.0.1", "", "tok-approver-0002", `{}`); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"status":"approved"`) || !strings.Contains(r.Body.String(), `"second_approver":"apr-2"`) {
		t.Fatalf("unexpected second approval response: %d %s", r.Code, r.Body.String())
	}
}
