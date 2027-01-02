// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEvidenceServeHandlerAuthAndCSP(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	h := newEvidenceServeHandler(dir, nil, false, "super-secret-token")

	// Health check stays unauthenticated and returns JSON.
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rw.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", rw.Code)
	}

	// Root without bearer token must return 401 with CSP header.
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/", nil))
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("root unauth status = %d, want 401", rw.Code)
	}
	if csp := rw.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("missing strict CSP header: %q", csp)
	}

	// Authenticated root returns HTML console.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer super-secret-token")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "Watchman Evidence Console") {
		t.Fatalf("root auth failed: code=%d body=%s", rw.Code, rw.Body.String())
	}

	// Authenticated report returns JSON verification report.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/report", nil)
	req.Header.Set("Authorization", "Bearer super-secret-token")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "verification_status") {
		t.Fatalf("report auth failed: code=%d body=%s", rw.Code, rw.Body.String())
	}
}
