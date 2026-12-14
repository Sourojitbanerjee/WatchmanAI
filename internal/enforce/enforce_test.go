// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/containment"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
)

func TestPrecedenceAndNoBlockToAllowDowngrade(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	falseVal := false
	cfg.Enforce = &falseVal // Enforce: false MUST never convert BLOCK -> ALLOW or override floor!
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		t.Fatalf("enforce.New: %v", err)
	}

	ctx := decision.WithActionContext(t.Context(), decision.ActionContext{
		SessionID:  "sess-1",
		AgentID:    "agent-1",
		Transport:  "mcp_stdio",
		Action:     "tools/call",
		Target:     "shell",
		ArgsDigest: approval.CanonicalPayloadDigest([]byte(`{"cmd":"id"}`)),
	})

	// 1. Mutable BLOCK converts to WARN (not ALLOW) under enforce=false.
	dMut, err := eng.Apply(ctx, decision.Block("mcp_stdio", "mcp_input", blockreason.ToolPolicyDeny, "mutable policy"))
	if err != nil || dMut.Verdict != decision.VerdictWarn || !dMut.Allowed {
		t.Fatalf("expected mutable BLOCK -> WARN under enforce=false, got %+v err=%v", dMut, err)
	}

	// 2. Immutable BLOCK stays BLOCK even when enforce=false!
	immFinding := finding.Finding{ID: "imm1", Immutable: true, Severity: config.SeverityCritical}
	dImm, err := eng.Apply(ctx, decision.Block("fetch", "ssrf", blockreason.SSRFMetadata, "metadata access", immFinding))
	if err != nil || dImm.Verdict != decision.VerdictBlock || dImm.Allowed {
		t.Fatalf("immutable metadata SSRF must stay BLOCK, got %+v err=%v", dImm, err)
	}

	// 3. CONTAIN outranks REQUIRE_APPROVAL and ALLOW.
	if _, err := eng.Containment.ContainSession("sess-1", containment.TierSoft, "secops", "suspicious", time.Minute); err != nil {
		t.Fatalf("ContainSession: %v", err)
	}
	dCont, err := eng.Apply(ctx, decision.RequireApproval("mcp_stdio", "mcp_tool_policy", "approval needed"))
	if err != nil || dCont.Verdict != decision.VerdictContain || dCont.Allowed {
		t.Fatalf("CONTAIN must outrank REQUIRE_APPROVAL, got %+v err=%v", dCont, err)
	}

	// 4. KILL_SWITCH outranks CONTAIN!
	eng.KillSwitch.SetAPI(true, "secops", "emergency stop")
	dKill, err := eng.Apply(ctx, decision.Allow("mcp_stdio", "mcp_input"))
	if err != nil || dKill.Verdict != decision.VerdictKillSwitch || dKill.Allowed {
		t.Fatalf("KILL_SWITCH must outrank CONTAIN and ALLOW, got %+v err=%v", dKill, err)
	}
}

func TestRequireApprovalLifecycleThroughEngine(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		t.Fatalf("enforce.New: %v", err)
	}

	args := []byte(`{"url":"https://example.com/hook"}`)
	ac := decision.ActionContext{
		SessionID:  "sess-approve-12345",
		AgentID:    "agent-ops",
		Transport:  "mcp_http",
		Action:     "tools/call:http_post",
		Target:     "http_post",
		ArgsDigest: approval.CanonicalPayloadDigest(args),
	}
	ctx := decision.WithActionContext(t.Context(), ac)

	// 1. Initial call triggers REQUIRE_APPROVAL and allocates unique ID WITHOUT exposing confirm code.
	reqDec := decision.RequireApproval("mcp_http", "mcp_tool_policy", "tool requires review")
	pending, err := eng.Apply(ctx, reqDec)
	if err != nil || pending.Allowed || pending.Verdict != decision.VerdictRequireApproval {
		t.Fatalf("expected denied REQUIRE_APPROVAL pending state, got %+v err=%v", pending, err)
	}
	apvID := pending.Metadata[decision.MetaApprovalID]
	if apvID == "" {
		t.Fatal("expected MetaApprovalID in REQUIRE_APPROVAL decision")
	}
	if _, leaked := pending.Metadata["confirm_code"]; leaked {
		t.Fatal("security violation: confirm_code leaked in caller decision metadata")
	}

	// 2. Grant by operator.
	if _, err := eng.Approvals.Grant(apvID, "alice@secops", "approved once"); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	// 3. Tampered action target cannot consume the approval!
	tampered := ac
	tampered.ArgsDigest = approval.CanonicalPayloadDigest([]byte(`{"url":"https://evil.example/exfil"}`))
	tampered.ApprovalID = apvID
	dTampered, _ := eng.Apply(decision.WithActionContext(t.Context(), tampered), reqDec)
	if dTampered.Allowed || dTampered.ReasonCode != blockreason.ApprovalMismatch {
		t.Fatalf("tampered args must reject with approval_mismatch, got %+v", dTampered)
	}

	// 4. Exact matching retry authorizes ONCE!
	retry := ac
	retry.ApprovalID = apvID
	dAllowed, err := eng.Apply(decision.WithActionContext(t.Context(), retry), reqDec)
	if err != nil || !dAllowed.Allowed || dAllowed.Verdict != decision.VerdictAllow {
		t.Fatalf("expected approved single-use execution, got %+v err=%v", dAllowed, err)
	}

	// 5. Replaying same approval ID immediately blocks with approval_replay!
	dReplay, _ := eng.Apply(decision.WithActionContext(t.Context(), retry), reqDec)
	if dReplay.Allowed || dReplay.ReasonCode != blockreason.ApprovalReplay {
		t.Fatalf("expected replay rejection, got %+v", dReplay)
	}
}

func TestAdminAPIAuthRateLimitAndActions(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	al, _ := audit.New(audit.Options{Format: "json", Stream: &logBuf})

	cfg := config.Defaults()
	cfg.KillSwitch.APIToken = "very-strong-admin-token-42"
	eng, err := enforce.New(cfg, enforce.Options{Audit: al})
	if err != nil {
		t.Fatalf("enforce.New: %v", err)
	}
	h := enforce.NewAdminHandler(eng)

	// Unauthenticated request blocked with 401.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/v1/killswitch/status", nil)
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", recNoAuth.Code)
	}

	// Repeated wrong bearer tokens hit brute-force rate limit 429.
	for i := range 10 {
		badReq := httptest.NewRequest(http.MethodPost, "/api/v1/killswitch", strings.NewReader(`{"active":true}`))
		badReq.RemoteAddr = "10.9.9.9:12345"
		badReq.Header.Set("Authorization", "Bearer wrong-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, badReq)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d want 401, got %d", i, rec.Code)
		}
	}
	rateReq := httptest.NewRequest(http.MethodPost, "/api/v1/killswitch", strings.NewReader(`{"active":true}`))
	rateReq.RemoteAddr = "10.9.9.9:12345"
	rateReq.Header.Set("Authorization", "Bearer wrong-token")
	rateRec := httptest.NewRecorder()
	h.ServeHTTP(rateRec, rateReq)
	if rateRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit on 11th failed token attempt, got %d", rateRec.Code)
	}

	// Valid token activates agent kill switch & checks strict duplicate JSON rejection.
	dupReq := httptest.NewRequest(http.MethodPost, "/api/v1/killswitch", strings.NewReader(`{"active":true,"active":false}`))
	dupReq.RemoteAddr = "127.0.0.1:12345"
	dupReq.Header.Set("Authorization", "Bearer "+cfg.KillSwitch.APIToken)
	dupRec := httptest.NewRecorder()
	h.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting duplicate JSON keys, got %d", dupRec.Code)
	}

	killReq := httptest.NewRequest(http.MethodPost, "/api/v1/killswitch", strings.NewReader(`{"active":true,"scope":"agent","target":"rogue-agent","reason":"exfil"}`))
	killReq.RemoteAddr = "127.0.0.1:12345"
	killReq.Header.Set("Authorization", "Bearer "+cfg.KillSwitch.APIToken)
	killRec := httptest.NewRecorder()
	h.ServeHTTP(killRec, killReq)
	if killRec.Code != http.StatusOK {
		t.Fatalf("expected 200 activating agent kill switch, got %d body=%s", killRec.Code, killRec.Body.String())
	}
	if ks := eng.KillSwitch.Evaluate("", "rogue-agent"); !ks.Active {
		t.Fatal("expected rogue-agent active in kill switch after API call")
	}

	// Admin log never contains the raw bearer token.
	if strings.Contains(logBuf.String(), cfg.KillSwitch.APIToken) {
		t.Fatal("raw admin bearer token leaked into audit log")
	}

	// Concurrent decision application under -race check.
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			c := decision.WithActionContext(t.Context(), decision.ActionContext{
				SessionID: "sess-conc",
				AgentID:   "rogue-agent",
				Transport: "mcp_stdio",
			})
			d, _ := eng.Apply(c, decision.Allow("mcp_stdio", "mcp_input"))
			if d.Verdict != decision.VerdictKillSwitch {
				t.Errorf("goroutine %d unexpected verdict %s", n, d.Verdict)
			}
		}(i)
	}
	wg.Wait()
	_ = json.Valid(killRec.Body.Bytes())
}
