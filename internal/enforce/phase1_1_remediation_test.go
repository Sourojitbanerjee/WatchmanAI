// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

func newPhase11Admin(t *testing.T) (*AdminHandler, *Engine, *bytes.Buffer, func(time.Duration), string) {
	t.Helper()
	var logBuf bytes.Buffer
	al, err := audit.New(audit.Options{Format: "json", Stream: &logBuf, IncludeAllowed: true, IncludeBlocked: true})
	if err != nil {
		t.Fatal(err)
	}
	const token = "phase11-admin-secret-token"
	cfg := config.Defaults()
	cfg.KillSwitch.APIToken = token
	eng, err := New(cfg, Options{Audit: al})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	var mu sync.Mutex
	cur := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	h := NewAdminHandler(eng)
	h.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}
	return h, eng, &logBuf, advance, token
}

func sendAdminStatus(h *AdminHandler, remoteAddr, token string) int {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/killswitch/status", nil)
	req.RemoteAddr = remoteAddr
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func saturateLockedOutIPs(t *testing.T, h *AdminHandler) {
	t.Helper()
	for i := range authMaxTrackedIPs {
		ip := fmt.Sprintf("100.64.%d.%d:1000", i/250, (i%250)+1)
		for range authMaxFailuresWindow {
			if code := sendAdminStatus(h, ip, "wrong"); code != http.StatusUnauthorized {
				t.Fatalf("saturate %s: got %d, want 401", ip, code)
			}
		}
	}
}

func TestPhase11OverflowValidAuthNeverSelfLocks(t *testing.T) {
	t.Parallel()
	h, _, _, _, token := newPhase11Admin(t)
	saturateLockedOutIPs(t, h)

	// 50 valid requests from brand-new rotating IPs must never self-lock overflow.
	for i := range 50 {
		ip := fmt.Sprintf("203.0.113.%d:4000", (i%250)+1)
		if code := sendAdminStatus(h, ip, token); code != http.StatusOK {
			t.Fatalf("valid request %d from %s failed under saturation: got %d, want 200", i, ip, code)
		}
	}

	h.authMu.Lock()
	ovFail, ovInFlight, tracked := h.overflow.failures, h.overflowInFlight, len(h.failures)
	h.authMu.Unlock()
	if ovFail != 0 || ovInFlight != 0 {
		t.Fatalf("valid requests polluted overflow state: failures=%d inFlight=%d", ovFail, ovInFlight)
	}
	if tracked != authMaxTrackedIPs {
		t.Fatalf("locked-out slots modified: got %d, want %d", tracked, authMaxTrackedIPs)
	}
}

func TestPhase11OverflowValidAuthDoesNotResetFailures(t *testing.T) {
	t.Parallel()
	h, _, _, _, token := newPhase11Admin(t)
	saturateLockedOutIPs(t, h)

	// Accumulate 9 failures in overflow (1 below lockout).
	for i := range authMaxFailuresWindow - 1 {
		ip := fmt.Sprintf("198.18.1.%d:5000", i+1)
		if code := sendAdminStatus(h, ip, "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("invalid overflow %d: got %d, want 401", i, code)
		}
	}

	// Valid requests from brand-new rotating IPs still succeed and do NOT reset the 9 failures.
	for i := range 30 {
		ip := fmt.Sprintf("198.51.100.%d:6000", i+1)
		if code := sendAdminStatus(h, ip, token); code != http.StatusOK {
			t.Fatalf("valid request %d under 9/10 overflow failed: got %d, want 200", i, code)
		}
	}
	h.authMu.Lock()
	ovFail := h.overflow.failures
	h.authMu.Unlock()
	if ovFail != authMaxFailuresWindow-1 {
		t.Fatalf("valid requests reset overflow failures: got %d, want %d", ovFail, authMaxFailuresWindow-1)
	}

	// The 10th invalid overflow attempt locks out overflow; 11th returns 429 immediately.
	if code := sendAdminStatus(h, "198.18.1.99:5000", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("10th invalid overflow: got %d, want 401", code)
	}
	if code := sendAdminStatus(h, "198.18.1.100:5000", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("11th invalid overflow: got %d, want 429", code)
	}
}

func TestPhase11OverflowTrustedIPExpiryAndBoundedMemory(t *testing.T) {
	t.Parallel()
	h, _, _, advance, token := newPhase11Admin(t)

	// Operator authenticates from a known IP before saturation.
	const operatorIP = "203.0.113.10:443"
	if code := sendAdminStatus(h, operatorIP, token); code != http.StatusOK {
		t.Fatalf("initial operator auth: got %d, want 200", code)
	}
	// Populate > authMaxTrustedIPs to verify LRU bound.
	for i := range authMaxTrustedIPs + 40 {
		ip := fmt.Sprintf("192.0.2.%d:9000", (i%250)+1)
		if code := sendAdminStatus(h, ip, token); code != http.StatusOK {
			t.Fatalf("seed trusted %s: got %d", ip, code)
		}
	}
	// Refresh operatorIP so it remains in the bounded trusted map.
	if code := sendAdminStatus(h, operatorIP, token); code != http.StatusOK {
		t.Fatalf("refresh operator auth: got %d", code)
	}
	h.authMu.Lock()
	trustedLen := len(h.trustedIPs)
	h.authMu.Unlock()
	if trustedLen > authMaxTrustedIPs {
		t.Fatalf("trustedIPs exceeded bound: got %d, max %d", trustedLen, authMaxTrustedIPs)
	}

	// Saturate all 1,024 tracked slots AND lock out overflow with 10 invalid guesses.
	saturateLockedOutIPs(t, h)
	for i := range authMaxFailuresWindow {
		if code := sendAdminStatus(h, fmt.Sprintf("198.18.2.%d:3000", i+1), "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("overflow fill %d: got %d, want 401", i, code)
		}
	}

	// Previously authenticated operatorIP still succeeds despite overflow lockout.
	if code := sendAdminStatus(h, operatorIP, token); code != http.StatusOK {
		t.Fatalf("trusted operator blocked by unrelated overflow lockout: got %d, want 200", code)
	}
	// An unseen IP presenting wrong OR valid token is rate-limited while overflow is locked out
	// (preventing an online 200-vs-429 brute-force oracle for unseen IPs).
	if code := sendAdminStatus(h, "198.18.3.1:3000", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("unseen invalid IP during overflow lockout: got %d, want 429", code)
	}
	if code := sendAdminStatus(h, "198.18.3.2:3000", token); code != http.StatusTooManyRequests {
		t.Fatalf("unseen valid IP during active overflow lockout should hit 429 (no oracle), got %d", code)
	}

	// Single bad token from operatorIP immediately revokes its trusted bypass.
	if code := sendAdminStatus(h, operatorIP, "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("bad token from trusted IP: got %d, want 401", code)
	}
	if code := sendAdminStatus(h, operatorIP, token); code != http.StatusTooManyRequests {
		t.Fatalf("revoked trusted IP bypassed overflow lockout: got %d, want 429", code)
	}

	// Original locked-out abusive IP stays locked out.
	if code := sendAdminStatus(h, "100.64.0.1:9999", token); code != http.StatusTooManyRequests {
		t.Fatalf("locked-out abusive IP bypassed lockout: got %d, want 429", code)
	}

	// Advancing past authFailureWindow expires overflow and tracked lockouts cleanly.
	advance(authFailureWindow + time.Second)
	if code := sendAdminStatus(h, "198.18.3.2:3000", token); code != http.StatusOK {
		t.Fatalf("post-expiry valid request failed: got %d, want 200", code)
	}
	h.authMu.Lock()
	ovFail := h.overflow.failures
	h.authMu.Unlock()
	if ovFail != 0 {
		t.Fatalf("overflow failed to reset after expiry: got %d", ovFail)
	}
}

func TestPhase11OverflowConcurrentSaturation(t *testing.T) {
	t.Parallel()
	h, _, _, _, token := newPhase11Admin(t)
	const trustedIP = "203.0.113.77:8080"
	if code := sendAdminStatus(h, trustedIP, token); code != http.StatusOK {
		t.Fatalf("seed trustedIP: got %d", code)
	}
	saturateLockedOutIPs(t, h)

	var wg sync.WaitGroup
	for g := range 32 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 40 {
				switch (id + j) % 3 {
				case 0:
					if code := sendAdminStatus(h, trustedIP, token); code != http.StatusOK {
						t.Errorf("trustedIP got %d under concurrent saturation", code)
					}
				case 1:
					_ = sendAdminStatus(h, fmt.Sprintf("198.51.%d.%d:4000", id, j+1), token)
				default:
					_ = sendAdminStatus(h, fmt.Sprintf("198.18.%d.%d:4000", id, j+1), "wrong")
				}
			}
		}(g)
	}
	wg.Wait()

	h.authMu.Lock()
	tracked, trusted, inFlight := len(h.failures), len(h.trustedIPs), h.overflowInFlight
	h.authMu.Unlock()
	if tracked > authMaxTrackedIPs {
		t.Fatalf("failures exceeded cap: %d > %d", tracked, authMaxTrackedIPs)
	}
	if trusted > authMaxTrustedIPs {
		t.Fatalf("trustedIPs exceeded cap: %d > %d", trusted, authMaxTrustedIPs)
	}
	if inFlight != 0 {
		t.Fatalf("overflowInFlight leaked: got %d, want 0", inFlight)
	}
	if code := sendAdminStatus(h, "100.64.0.1:1234", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("original locked-out IP flushed during concurrent saturation: got %d", code)
	}
}

func TestPhase11OverflowGenerationPreventsStaleMutation(t *testing.T) {
	t.Parallel()
	h, _, _, advance, _ := newPhase11Admin(t)
	h.authMu.Lock()
	h.overflow = authBucket{failures: 5, windowStart: h.now()}
	h.overflowInFlight = 2
	genBefore := h.overflowGen
	advance(authFailureWindow + time.Second)
	h.pruneExpiredAuthBucketsLocked(h.now())
	genAfter := h.overflowGen
	ovFail, ovInFlight := h.overflow.failures, h.overflowInFlight
	h.authMu.Unlock()

	if genAfter != genBefore+1 {
		t.Fatalf("overflowGen did not advance on rollover: before=%d after=%d", genBefore, genAfter)
	}
	if ovFail != 0 || ovInFlight != 0 {
		t.Fatalf("overflow failed to clear cleanly on rollover: failures=%d inFlight=%d", ovFail, ovInFlight)
	}
}

func TestPhase11ApprovalActionAndAuditMaskSessionIDs(t *testing.T) {
	t.Parallel()
	h, eng, logBuf, _, token := newPhase11Admin(t)

	cases := []struct {
		name      string
		sessionID string
		action    string
		wantMask  string
	}{
		{name: "short 7 chars approve", sessionID: "apvtok7", action: "approve", wantMask: "sess:[REDACTED]"},
		{name: "exact 10 chars deny", sessionID: "1234567890", action: "deny", wantMask: "sess:[REDACTED]"},
		{name: "long >10 chars approve", sessionID: "sess-approval-secret-token-999999", action: "approve", wantMask: "sess-app..."},
		{name: "empty session deny", sessionID: "", action: "deny", wantMask: ""},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := approval.Binding{
				SessionID:  tc.sessionID,
				AgentID:    "agent-p11",
				Transport:  "mcp_http",
				Action:     "tools/call:test",
				Target:     fmt.Sprintf("tool_%d", i),
				ArgsDigest: approval.CanonicalPayloadDigest([]byte(fmt.Sprintf(`{"i":%d}`, i))),
				PolicyHash: eng.Config().CanonicalPolicyHash(),
			}
			out, err := eng.Approvals.EvaluateAndConsume(b, "", "approval needed")
			if err != nil || out.Record.ID == "" {
				t.Fatalf("create pending approval: rec=%+v err=%v", out.Record, err)
			}

			// List endpoint masks session ID.
			listReq := httptest.NewRequest(http.MethodGet, "/api/v1/approvals?status=pending", nil)
			listReq.Header.Set("Authorization", "Bearer "+token)
			listRec := httptest.NewRecorder()
			h.ServeHTTP(listRec, listReq)
			if listRec.Code != http.StatusOK {
				t.Fatalf("list status=%d body=%s", listRec.Code, listRec.Body.String())
			}
			if tc.sessionID != "" && strings.Contains(listRec.Body.String(), tc.sessionID) {
				t.Fatalf("raw session_id %q leaked in approvals list: %s", tc.sessionID, listRec.Body.String())
			}

			// Action endpoint (approve/deny) also masks session ID and clears confirm code.
			actReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+out.Record.ID+"/"+tc.action,
				bytes.NewBufferString(`{"approver":"reviewer","reason":"checked"}`))
			actReq.Header.Set("Authorization", "Bearer "+token)
			actRec := httptest.NewRecorder()
			h.ServeHTTP(actRec, actReq)
			if actRec.Code != http.StatusOK {
				t.Fatalf("%s status=%d body=%s", tc.action, actRec.Code, actRec.Body.String())
			}
			if tc.sessionID != "" && strings.Contains(actRec.Body.String(), tc.sessionID) {
				t.Fatalf("raw session_id %q leaked in approval %s response: %s", tc.sessionID, tc.action, actRec.Body.String())
			}
			var decoded approval.Record
			if err := json.Unmarshal(actRec.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("decode approval action response: %v", err)
			}
			if decoded.Binding.SessionID != tc.wantMask {
				t.Fatalf("masked session_id = %q, want %q", decoded.Binding.SessionID, tc.wantMask)
			}
			if decoded.ConfirmCode != "" {
				t.Fatal("confirm_code leaked in approval action response")
			}

			// Internal approval binding must remain intact so single-use consumption still works.
			if tc.action == "approve" {
				consumed, cerr := eng.Approvals.EvaluateAndConsume(b, out.Record.ID, "retry")
				if cerr != nil || !consumed.Approved {
					t.Fatalf("internal approval binding corrupted after masked HTTP response: approved=%v err=%v", consumed.Approved, cerr)
				}
			}

			// Audit log must never contain raw short or long session IDs.
			if tc.sessionID != "" && strings.Contains(logBuf.String(), tc.sessionID) {
				t.Fatalf("raw session_id %q leaked in audit log: %s", tc.sessionID, logBuf.String())
			}
		})
	}
	_ = decision.VerdictAllow
}
