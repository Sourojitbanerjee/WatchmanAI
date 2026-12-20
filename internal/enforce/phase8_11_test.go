// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

func TestPhase811ConfigDriftDetectionViaCanonicalPolicyHash(t *testing.T) {
	base := config.Defaults()
	drifted := config.Defaults()
	f := false
	drifted.Enforce = &f

	if base.CanonicalPolicyHash() == drifted.CanonicalPolicyHash() {
		t.Fatal("expected CanonicalPolicyHash to detect enforce=false policy drift")
	}

	driftedSSRF := config.Defaults()
	driftedSSRF.SSRF.AllowPrivateIPs = true
	if base.CanonicalPolicyHash() == driftedSSRF.CanonicalPolicyHash() {
		t.Fatal("expected CanonicalPolicyHash to detect ssrf.allow_private_ips drift")
	}
}

func TestPhase811IncidentResponseAuthorizationAndEvidence(t *testing.T) {
	cfg := config.Defaults()
	cfg.KillSwitch.APIToken = "phase811-admin-token-0123456789"
	eng, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ah := NewAdminHandler(eng)

	// 1. Unauthorized containment attempt must be denied.
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/containment/contain", bytes.NewBufferString(`{"scope":"session","target":"sess-inc-1","tier":"hard","reason":"incident"}`))
	unauthRec := httptest.NewRecorder()
	ah.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthorized containment, got %d", unauthRec.Code)
	}

	// 2. Authorized containment engages and blocks subsequent session actions.
	authReq := httptest.NewRequest(http.MethodPost, "/api/v1/containment/contain", bytes.NewBufferString(`{"scope":"session","target":"sess-inc-1","tier":"hard","reason":"incident"}`))
	authReq.Header.Set("Authorization", "Bearer "+cfg.KillSwitch.APIToken)
	authRec := httptest.NewRecorder()
	ah.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorized containment, got %d (%s)", authRec.Code, authRec.Body.String())
	}

	ctx := decision.WithActionContext(context.Background(), decision.ActionContext{
		SessionID: "sess-inc-1",
		Transport: "fetch",
		Action:    "GET",
		Target:    "https://example.com",
	})
	dec, err := eng.Apply(ctx, decision.Allow("fetch", "url"))
	if err != nil {
		t.Fatal(err)
	}
	if dec.Allowed || dec.Verdict != decision.VerdictContain {
		t.Fatalf("expected CONTAIN verdict for contained session, got %+v", dec)
	}

	// 3. Recovery verification: authorized release restores normal ALLOW.
	relReq := httptest.NewRequest(http.MethodPost, "/api/v1/containment/release", bytes.NewBufferString(`{"scope":"session","target":"sess-inc-1","reason":"verified recovery"}`))
	relReq.Header.Set("Authorization", "Bearer "+cfg.KillSwitch.APIToken)
	relRec := httptest.NewRecorder()
	ah.ServeHTTP(relRec, relReq)
	if relRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorized release, got %d (%s)", relRec.Code, relRec.Body.String())
	}
	var status map[string]any
	if err := json.Unmarshal(relRec.Body.Bytes(), &status); err != nil {
		t.Fatalf("expected JSON response from containment release: %v", err)
	}
	if strings.Contains(relRec.Body.String(), cfg.KillSwitch.APIToken) {
		t.Fatal("admin token leaked in containment response")
	}

	decAfter, err := eng.Apply(ctx, decision.Allow("fetch", "url"))
	if err != nil {
		t.Fatal(err)
	}
	if !decAfter.Allowed {
		t.Fatalf("expected ALLOW after authorized containment release, got %+v", decAfter)
	}
}
