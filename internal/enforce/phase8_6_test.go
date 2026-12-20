// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

func phase86BoolPtr(v bool) *bool { return &v }

func phase86EvidenceBytes(t *testing.T, dir string) int64 {
	t.Helper()
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		t.Fatalf("walk evidence dir: %v", err)
	}
	return total
}

func TestPhase86PolicyLifecycleRecordedInEvidence(t *testing.T) {
	t.Parallel()

	eff := config.EffectiveEvidencePolicy{Enabled: true, RecordingPolicy: config.EvidenceRecordingBlocksOnly}
	for _, eventType := range []string{"policy_config_updated", "policy_config_rejected", "policy_config_reload_failed"} {
		verdict := decision.VerdictBlock
		if eventType == "policy_config_updated" {
			verdict = decision.VerdictAllow
		}
		ev := decision.EvidenceInput{
			EventType: eventType,
			Decision:  decision.Decision{Verdict: verdict, Allowed: verdict == decision.VerdictAllow},
		}
		if !shouldRecordEvidence(eff, ev) {
			t.Fatalf("policy lifecycle event %s must be recorded even under blocks_only", eventType)
		}
	}
}

func TestPhase86StaleApprovalInvalidatedByPolicyUpdate(t *testing.T) {
	const token = "phase86-admin-token-very-secret"
	eng, evDir, _, _, auditBuf := setupPhase5TestEngine(t, func(cfg *config.Config) {
		cfg.KillSwitch.APIToken = token
		cfg.Approvals.Enabled = true
	})
	defer eng.Close()

	ac := decision.ActionContext{
		SessionID: "sess-86-approval", AgentID: "agent-86", Transport: "mcp_stdio",
		Action: "tools/call:shell", Target: "shell", ArgsDigest: "phase86-args-digest",
	}
	ctx := decision.WithActionContext(context.Background(), ac)
	req := decision.RequireApproval("mcp_stdio", "mcp_tool_policy", "operator approval required")

	pending, err := eng.Apply(ctx, req)
	if err != nil || pending.Metadata[decision.MetaApprovalID] == "" {
		t.Fatalf("pending approval: dec=%+v err=%v", pending, err)
	}
	apvID := pending.Metadata[decision.MetaApprovalID]
	if _, err := eng.Approvals.Grant(apvID, "ops", "approved before policy change"); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	oldHash := eng.Config().CanonicalPolicyHash()
	cand := eng.Config().Clone()
	cand.Approvals.TTLSeconds = 600
	newHash := cand.CanonicalPolicyHash()
	if newHash == oldHash {
		t.Fatal("test candidate must change canonical policy hash")
	}
	beforeEvidence := phase86EvidenceBytes(t, evDir)

	if err := eng.UpdateConfigWithActor(cand, "phase86-admin", "policy update test"); err != nil {
		t.Fatalf("UpdateConfigWithActor: %v", err)
	}
	if got := eng.Config().CanonicalPolicyHash(); got != newHash {
		t.Fatalf("active policy hash = %s, want %s", got, newHash)
	}
	rec, ok := eng.Approvals.Get(apvID)
	if !ok || rec.Status != approval.StatusExpired {
		t.Fatalf("stale approval must be expired after policy change, got ok=%v rec=%+v", ok, rec)
	}
	afterEvidence := phase86EvidenceBytes(t, evDir)
	if afterEvidence <= beforeEvidence {
		t.Fatalf("expected evidence receipt for policy update, size unchanged %d", afterEvidence)
	}
	if !strings.Contains(auditBuf.String(), "policy_config_updated") {
		t.Fatalf("expected policy_config_updated audit event, log=%s", auditBuf.String())
	}
	if !strings.Contains(auditBuf.String(), "approval_policy_invalidated") {
		t.Fatalf("expected approval_policy_invalidated audit event, log=%s", auditBuf.String())
	}
	if strings.Contains(auditBuf.String(), token) {
		t.Fatal("admin token leaked into policy update audit log")
	}

	retryAC := ac
	retryAC.ApprovalID = apvID
	retry, err := eng.Apply(decision.WithActionContext(context.Background(), retryAC), req)
	if err != nil {
		t.Fatalf("Apply retry: %v", err)
	}
	if retry.Allowed || retry.Verdict != decision.VerdictRequireApproval {
		t.Fatalf("stale approval must not authorize after policy change, got %+v", retry)
	}
}

func TestPhase86RejectedReloadPreservesPolicyAndAudits(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	var logBuf bytes.Buffer
	al, err := audit.New(audit.Options{Format: "json", Stream: &logBuf, IncludeAllowed: true, IncludeBlocked: true})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	cfg.KillSwitch.APIToken = "phase86-token-not-audited"
	eng, err := New(cfg, Options{Audit: al})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	before := eng.Config()
	beforeHash := before.CanonicalPolicyHash()
	bad := before.Clone()
	bad.Mode = config.ModeStrict
	bad.Enforce = phase86BoolPtr(false) // invalid strict downgrade
	bad.KillSwitch.APIToken = "SECRET-CANDIDATE-TOKEN"

	if err := eng.UpdateConfigChecked(bad); err == nil {
		t.Fatal("invalid strict enforce:false reload must be rejected")
	}
	if eng.Config() != before || eng.Config().CanonicalPolicyHash() != beforeHash {
		t.Fatal("rejected reload must keep the previous active policy")
	}
	if !strings.Contains(logBuf.String(), "policy_config_rejected") {
		t.Fatalf("expected policy_config_rejected audit event, got %s", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "SECRET-CANDIDATE-TOKEN") {
		t.Fatal("rejected candidate secret leaked into audit log")
	}
}

func TestPhase86PartialReloadFailureLeavesNoGap(t *testing.T) {
	eng, _, _, _, auditBuf := setupPhase5TestEngine(t, func(cfg *config.Config) {
		cfg.KillSwitch.APIToken = "phase86-partial-token"
		cfg.Approvals.Enabled = true
	})
	defer eng.Close()

	ac := decision.ActionContext{
		SessionID: "sess-86-partial", AgentID: "agent-86", Transport: "mcp_stdio",
		Action: "tools/call:shell", Target: "shell", ArgsDigest: "digest-partial",
	}
	ctx := decision.WithActionContext(context.Background(), ac)
	req := decision.RequireApproval("mcp_stdio", "mcp_tool_policy", "approval needed")
	pending, err := eng.Apply(ctx, req)
	if err != nil || pending.Metadata[decision.MetaApprovalID] == "" {
		t.Fatalf("pending approval: %+v err=%v", pending, err)
	}
	apvID := pending.Metadata[decision.MetaApprovalID]
	if _, err := eng.Approvals.Grant(apvID, "ops", "approved"); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	eng.KillSwitch.SetAPI(true, "ops", "active emergency stop")
	oldHash := eng.Config().CanonicalPolicyHash()
	before := eng.Config()
	cand := before.Clone()
	cand.Approvals.RequirePolicyMatch = phase86BoolPtr(false) // valid config, rejected live reload
	if err := eng.UpdateConfigChecked(cand); err == nil || !strings.Contains(err.Error(), "require_policy_match") {
		t.Fatalf("expected partial reload failure from approvals policy binding, got %v", err)
	}
	if eng.Config() != before || eng.Config().CanonicalPolicyHash() != oldHash {
		t.Fatal("failed partial reload changed active config")
	}
	rec, ok := eng.Approvals.Get(apvID)
	if !ok || rec.Status != approval.StatusApproved {
		t.Fatalf("failed reload must not invalidate approvals, got ok=%v rec=%+v", ok, rec)
	}
	if ks := eng.KillSwitch.Evaluate("sess-86-partial", "agent-86"); !ks.Active {
		t.Fatal("failed reload dropped active kill switch")
	}
	if !strings.Contains(auditBuf.String(), "policy_config_reload_failed") {
		t.Fatalf("expected policy_config_reload_failed audit event, got %s", auditBuf.String())
	}
	eng.KillSwitch.SetAPI(false, "ops", "clear")
}

func TestPhase86ConcurrentReloadsSerialized(t *testing.T) {
	t.Parallel()

	cfgA := config.Defaults()
	cfgA.DLP.ScanEnv = false
	cfgB := config.Defaults()
	cfgB.DLP.ScanEnv = false
	cfgB.DLP.MinEnvSecretLength = 32
	if cfgA.CanonicalPolicyHash() == cfgB.CanonicalPolicyHash() {
		t.Fatal("candidates must have distinct policy hashes")
	}
	eng, err := New(cfgA, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 25 {
				cand := cfgA
				if (g+i)%2 == 1 {
					cand = cfgB
				}
				if err := eng.UpdateConfigWithActor(cand.Clone(), "phase86_concurrency", "concurrent reload"); err != nil {
					t.Errorf("reload failed: %v", err)
					return
				}
				got := eng.Config().CanonicalPolicyHash()
				if got != cfgA.CanonicalPolicyHash() && got != cfgB.CanonicalPolicyHash() {
					t.Errorf("observed mixed/partial policy hash %s", got)
					return
				}
				dec, err := eng.Apply(context.Background(), decision.Allow("fetch", "url"))
				if err != nil || !dec.Allowed || dec.Verdict != decision.VerdictAllow {
					t.Errorf("allow decision unexpectedly changed during reload: %+v err=%v", dec, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	final := eng.Config().CanonicalPolicyHash()
	if final != cfgA.CanonicalPolicyHash() && final != cfgB.CanonicalPolicyHash() {
		t.Fatalf("final config hash %s matches no candidate", final)
	}
}

func TestPhase86AdminRejectsUnauthorizedMalformedAndInvalidControls(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	al, err := audit.New(audit.Options{Format: "json", Stream: &logBuf, IncludeAllowed: true, IncludeBlocked: true})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	const token = "phase86-admin-control-token"
	cfg := config.Defaults()
	cfg.KillSwitch.APIToken = token
	eng, err := New(cfg, Options{Audit: al})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()
	h := NewAdminHandler(eng)

	send := func(method, path, body string, authorized bool, remote string) *httptest.ResponseRecorder {
		var r *http.Request
		if body == "" {
			r = httptest.NewRequest(method, path, nil)
		} else {
			r = httptest.NewRequest(method, path, strings.NewReader(body))
		}
		if remote != "" {
			r.RemoteAddr = remote
		}
		if authorized {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	// Unauthorized mutations are rejected and do not change emergency state.
	if rec := send(http.MethodPost, "/api/v1/killswitch", `{"active":true}`, false, "10.86.0.1:1234"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized kill switch: got %d", rec.Code)
	}
	if rec := send(http.MethodPost, "/api/v1/containment/contain", `{"scope":"session","target":"s1","tier":"hard"}`, false, "10.86.0.1:1234"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized containment: got %d", rec.Code)
	}
	if eng.KillSwitch.Evaluate("s1", "agent").Active {
		t.Fatal("unauthorized request activated kill switch")
	}
	if recs := eng.Containment.List(); len(recs) != 0 {
		t.Fatalf("unauthorized request created containment: %+v", recs)
	}
	if strings.Contains(logBuf.String(), token) {
		t.Fatal("raw admin token leaked into audit log")
	}
	if !strings.Contains(logBuf.String(), "admin_auth_failed") {
		t.Fatal("expected admin_auth_failed audit event")
	}

	// Malformed/ambiguous emergency-control requests fail closed with 400.
	badRequests := []struct {
		name, method, path, body string
	}{
		{"missing active", http.MethodPost, "/api/v1/killswitch", `{}`},
		{"invalid kill scope", http.MethodPost, "/api/v1/killswitch", `{"active":true,"scope":"tenant"}`},
		{"agent kill missing target", http.MethodPost, "/api/v1/killswitch", `{"active":true,"scope":"agent"}`},
		{"contain invalid scope", http.MethodPost, "/api/v1/containment/contain", `{"scope":"cluster","target":"s1","tier":"hard"}`},
		{"contain invalid tier", http.MethodPost, "/api/v1/containment/contain", `{"scope":"session","target":"s1","tier":"severe"}`},
		{"contain empty target", http.MethodPost, "/api/v1/containment/contain", `{"scope":"session","target":"","tier":"hard"}`},
		{"contain negative duration", http.MethodPost, "/api/v1/containment/contain", `{"scope":"session","target":"s1","tier":"hard","duration_seconds":-1}`},
		{"release missing target", http.MethodPost, "/api/v1/containment/release", `{"scope":"session","target":""}`},
		{"malformed JSON", http.MethodPost, "/api/v1/killswitch", `{"active":`},
		{"duplicate JSON key", http.MethodPost, "/api/v1/killswitch", `{"active":true,"active":false}`},
		{"folded JSON key", http.MethodPost, "/api/v1/killswitch", `{"Active":true,"active":false}`},
		{"oversized body", http.MethodPost, "/api/v1/killswitch", `{"active":true,"reason":"` + strings.Repeat("a", 17*1024) + `"}`},
	}
	for _, tc := range badRequests {
		t.Run(tc.name, func(t *testing.T) {
			rec := send(tc.method, tc.path, tc.body, true, "10.86.0.2:1234")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: got %d body=%s, want 400", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// Wrong methods, traversal-like approval paths, and unknown endpoints.
	if rec := send(http.MethodGet, "/api/v1/containment/contain", "", true, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method: got %d want 405", rec.Code)
	}
	if rec := send(http.MethodPost, "/api/v1/approvals/../approve", `{"approver":"ops"}`, true, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("approval path traversal: got %d want 400", rec.Code)
	}
	if rec := send(http.MethodPost, "/api/v1/approvals/apv_1/approve/extra", `{"approver":"ops"}`, true, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("approval extra path segment: got %d want 400", rec.Code)
	}
	if rec := send(http.MethodGet, "/api/v1/unknown", "", true, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown endpoint: got %d want 404", rec.Code)
	}
	// Malformed/ambiguous HTTP framing rejected before authentication.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/killswitch", strings.NewReader(`{"active":true}`))
	req.Header.Add("Host", "evil.example")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous Host request: got %d want 400", rec.Code)
	}
	if eng.KillSwitch.Evaluate("s1", "agent").Active || len(eng.Containment.List()) != 0 {
		t.Fatal("rejected control requests must not change kill switch or containment state")
	}

	// Unconfigured subsystem fails closed rather than panicking.
	eng.Containment = nil
	if rec := send(http.MethodGet, "/api/v1/containment", "", true, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil containment: got %d want 503", rec.Code)
	}
}
