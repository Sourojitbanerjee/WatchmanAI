// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/containment"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
)

func TestAdminAuthRateLimiterResistsSpoofedIPFlush(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.KillSwitch.APIToken = "phase1-admin-token-99"
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Close() }()
	h := enforce.NewAdminHandler(eng)

	send := func(remoteAddr, token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/killswitch/status", nil)
		req.RemoteAddr = remoteAddr
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. Lock out attacker IP after 10 bad attempts.
	for i := range 10 {
		if code := send("192.0.2.50:4000", "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i, code)
		}
	}
	if code := send("192.0.2.50:4001", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("attacker lockout expected 429, got %d", code)
	}

	// 2. Rotate > 2,000 spoofed IPs sending 1 failed attempt each.
	for i := range 2500 {
		ip := fmt.Sprintf("198.51.%d.%d:5000", (i/250)%255, (i%250)+1)
		if code := send(ip, "bad"); code != http.StatusUnauthorized {
			t.Fatalf("spoofed ip %s: got %d, want 401", ip, code)
		}
	}

	// 3. Original attacker IP must STILL be locked out (no global clear).
	if code := send("192.0.2.50:4002", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("spoofed IP rotation flushed attacker lockout: got %d, want 429", code)
	}

	// 4. Legitimate operator from a fresh IP with valid token must still succeed.
	if code := send("203.0.113.10:6000", cfg.KillSwitch.APIToken); code != http.StatusOK {
		t.Fatalf("legitimate operator blocked after single-shot IP churn: got %d, want 200", code)
	}

	// 5. Concurrent flood check under -race.
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 25 {
				ip := fmt.Sprintf("10.%d.%d.1:7000", id, j)
				_ = send(ip, "wrong")
			}
		}(g)
	}
	wg.Wait()
	if code := send("192.0.2.50:4003", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("concurrent flood flushed attacker lockout: got %d, want 429", code)
	}
}

func TestAdminAuthRateLimiterIPv6CanonicalizationAndOverflowBound(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.KillSwitch.APIToken = "phase1-admin-overflow-token"
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Close() }()
	h := enforce.NewAdminHandler(eng)

	send := func(remoteAddr, token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/killswitch/status", nil)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Equivalent IPv6 representations must share a single rate-limit bucket.
	for range 5 {
		_ = send("[0:0:0:0:0:0:0:1]:1234", "wrong")
	}
	for range 5 {
		_ = send("[::1]:5678", "wrong")
	}
	if code := send("[::1]:9999", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("IPv6 canonical aliases bypassed limiter: got %d, want 429", code)
	}

	// Saturate all 1,024 slots with locked-out buckets; verify new spoofed IPs hit
	// overflow cap instead of evicting existing locked-out entries or allowing unlimited guesses.
	for i := range 1024 {
		ip := fmt.Sprintf("100.64.%d.%d:1000", i/250, (i%250)+1)
		for range 10 {
			_ = send(ip, "wrong")
		}
	}
	overflow429 := false
	for i := range 20 {
		ip := fmt.Sprintf("198.18.0.%d:2000", i+1)
		if send(ip, "wrong") == http.StatusTooManyRequests {
			overflow429 = true
			break
		}
	}
	if !overflow429 {
		t.Fatal("expected overflow bucket to rate-limit unknown IPs once all 1024 slots are locked out")
	}
	if code := send("[::1]:8888", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("locked-out ::1 evicted during saturation: got %d, want 429", code)
	}
}

func TestContainmentSessionRefLifecycleAndIsolation(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.KillSwitch.APIToken = "phase1-containment-token"
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Close() }()
	h := enforce.NewAdminHandler(eng)

	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+cfg.KillSwitch.APIToken)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rawShort := "tok99"
	rawLong := "sess-very-secret-bearer-token-value-123456"

	// Contain both a short and long raw session token.
	for _, raw := range []string{rawShort, rawLong} {
		rec := call(http.MethodPost, "/api/v1/containment/contain",
			`{"scope":"session","target":"`+raw+`","tier":"hard","duration_seconds":60,"reason":"drill"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("contain %q status=%d body=%s", raw, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), raw) {
			t.Fatalf("raw session token %q exposed in contain response: %s", raw, rec.Body.String())
		}
	}

	// List must return usable session_ref values and NEVER expose raw session tokens.
	listRec := call(http.MethodGet, "/api/v1/containment", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), rawShort) || strings.Contains(listRec.Body.String(), rawLong) {
		t.Fatalf("raw session token exposed in GET /api/v1/containment: %s", listRec.Body.String())
	}
	var listed struct {
		Records []containment.Record `json:"records"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listed.Records) != 2 {
		t.Fatalf("expected 2 containment records, got %d", len(listed.Records))
	}

	refShort := listed.Records[0].SessionRef
	if !strings.HasPrefix(refShort, "sref_") {
		t.Fatalf("expected sref_ handle, got %q", refShort)
	}

	// session_ref must NOT authenticate as or grant access to any session in SessionStore.
	if _, ok := eng.Sessions.Get(refShort); ok {
		t.Fatal("session_ref must not resolve to an internal session")
	}

	// Verify both sessions are actually contained before release.
	if c := eng.Containment.Check(rawShort, "", "fetch", "GET", "https://example.com"); !c.Blocked {
		t.Fatal("expected short session contained")
	}
	if c := eng.Containment.Check(rawLong, "", "fetch", "GET", "https://example.com"); !c.Blocked {
		t.Fatal("expected long session contained")
	}

	// Invalid, ambiguous, and wrong-scope release attempts must fail safely.
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"scope":"session","session_ref":"bad-ref"}`, http.StatusBadRequest},
		{`{"scope":"session","session_ref":"` + refShort + `","target":"` + rawShort + `"}`, http.StatusBadRequest},
		{`{"scope":"agent","session_ref":"` + refShort + `"}`, http.StatusBadRequest},
		{`{"scope":"session","session_ref":"sref_00000000000000000000000000000000"}`, http.StatusNotFound},
	} {
		rec := call(http.MethodPost, "/api/v1/containment/release", tc.body)
		if rec.Code != tc.want {
			t.Fatalf("release %s: got %d (%s), want %d", tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// Release both sessions using ONLY the session_ref values returned by list.
	for _, recItem := range listed.Records {
		relRec := call(http.MethodPost, "/api/v1/containment/release",
			`{"scope":"session","session_ref":"`+recItem.SessionRef+`","reason":"recovered"}`)
		if relRec.Code != http.StatusOK {
			t.Fatalf("release by session_ref %q failed: status=%d body=%s", recItem.SessionRef, relRec.Code, relRec.Body.String())
		}
		if strings.Contains(relRec.Body.String(), rawShort) || strings.Contains(relRec.Body.String(), rawLong) {
			t.Fatalf("raw token leaked on release response: %s", relRec.Body.String())
		}
		// Reusing the released session_ref must return 404.
		again := call(http.MethodPost, "/api/v1/containment/release",
			`{"scope":"session","session_ref":"`+recItem.SessionRef+`"}`)
		if again.Code != http.StatusNotFound {
			t.Fatalf("reused released session_ref got %d, want 404", again.Code)
		}
	}

	// Both sessions now allowed again.
	for _, raw := range []string{rawShort, rawLong} {
		ctx := decision.WithActionContext(t.Context(), decision.ActionContext{SessionID: raw, Transport: "fetch"})
		d, err := eng.Apply(ctx, decision.Allow("fetch", "url"))
		if err != nil || !d.Allowed {
			t.Fatalf("session %q should be released, got d=%+v err=%v", raw, d, err)
		}
	}
}

func TestEngineStartSessionReaperAndClose(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.SessionProfiling.SessionTTLMinutes = 1
	cfg.SessionProfiling.CleanupIntervalSeconds = 1
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		t.Fatal(err)
	}
	eng.StartSessionReaper(t.Context())
	if _, err := eng.Sessions.GetOrCreate("sess-engine-reaper"); err != nil {
		t.Fatal(err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("eng.Close: %v", err)
	}
}
