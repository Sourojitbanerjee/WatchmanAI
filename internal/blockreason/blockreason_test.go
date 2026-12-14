// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package blockreason

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVocabularyAndPrivacyGuarantees(t *testing.T) {
	t.Parallel()

	info := New(DLPMatch, SeverityCritical, RetryModified).
		WithLayer("dlp_scanner").
		WithRequestID("req-123.abc")
	if err := info.Validate(); err != nil {
		t.Fatalf("valid info failed: %v", err)
	}

	h := make(http.Header)
	info.WriteHeaders(h)
	if h.Get(HeaderReason) != "dlp_match" || h.Get(HeaderVersion) != "1" ||
		h.Get(HeaderSeverity) != "critical" || h.Get(HeaderRetry) != "with_modification" ||
		h.Get(HeaderLayer) != "dlp_scanner" || h.Get(HeaderRequestID) != "req-123.abc" {
		t.Fatalf("unexpected headers: %+v", h)
	}

	// Untrusted/secret-bearing inputs must never leak into bounded headers.
	malicious := New(Reason("sk-ant-api03-SECRET"), Severity("unknown"), Retry("whatever")).
		WithLayer("secret\r\nInject: true").
		WithRequestID("bad\r\nid\x00with spaces")
	if malicious.Reason != InternalError || malicious.Layer != "" || malicious.RequestID != "" {
		t.Fatalf("expected untrusted inputs sanitized, got %+v", malicious)
	}
	if reason := New(ToolPolicyDeny, SeverityHigh, RetryNever).WSCloseReason(); len(reason) > 123 || !strings.Contains(reason, "tool_policy_deny") {
		t.Fatalf("unexpected WSCloseReason: %q", reason)
	}
	for _, r := range []Reason{KillSwitch, SessionContained, ApprovalExpired, ApprovalReplay, ApprovalMismatch, ProcessIsolation, EvidenceFailure} {
		if err := New(r, SeverityCritical, RetryNever).WithLayer("enforcement").Validate(); err != nil {
			t.Fatalf("Phase 4 reason %q failed Validate: %v", r, err)
		}
	}
}

func TestWriteJSONError(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	WriteJSONError(rec, New(SSRFMetadata, SeverityCritical, RetryNever).WithLayer("ssrf"), http.StatusForbidden, "blocked\r\nmetadata")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if rec.Header().Get(HeaderReason) != string(SSRFMetadata) {
		t.Fatalf("missing block reason header: %+v", rec.Header())
	}
	var body struct {
		Error   string `json:"error"`
		Blocked bool   `json:"blocked"`
		Reason  Reason `json:"reason"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if !body.Blocked || body.Reason != SSRFMetadata || strings.ContainsAny(body.Error, "\r\n") {
		t.Fatalf("unexpected error JSON body: %+v", body)
	}
}
