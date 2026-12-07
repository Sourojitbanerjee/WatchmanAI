// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

func TestHeadersAndURLRedaction(t *testing.T) {
	t.Parallel()

	h := make(http.Header)
	h.Set("Authorization", "Bearer super-secret-bearer-token-999999")
	h.Set("Cookie", "session=xyz123456")
	h.Set("X-Api-Key", "sk-live-secret")
	h.Set("Content-Type", "application/json")

	red := Headers(h)
	if red["Authorization"] != "Bearer [REDACTED]" {
		t.Fatalf("Authorization = %q, want Bearer [REDACTED]", red["Authorization"])
	}
	if red["Cookie"] != "[REDACTED]" || red["X-Api-Key"] != "[REDACTED]" {
		t.Fatalf("sensitive headers not redacted: %+v", red)
	}
	if red["Content-Type"] != "application/json" {
		t.Fatalf("Content-Type = %q", red["Content-Type"])
	}

	rawURL := "https://alice:hunter2@api.example.com/v1?token=secret123&page=2&access_token=abc#frag"
	cleaned := URL(rawURL)
	if strings.Contains(cleaned, "hunter2") || strings.Contains(cleaned, "secret123") || strings.Contains(cleaned, "abc") || strings.Contains(cleaned, "frag") {
		t.Fatalf("URL leaked secret material: %q", cleaned)
	}
	if !strings.Contains(cleaned, "page=2") {
		t.Fatalf("non-sensitive query lost: %q", cleaned)
	}
}

func TestStringAndJSONPayloadRedactionWithScanner(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	secret := "sk-ant-api03-1234567890abcdefghijklmnop"
	msg := "deploy token=" + secret + " for staging"
	redacted, count := StringWithScanner(context.Background(), sc, msg)
	if count == 0 || strings.Contains(redacted, secret) || !strings.Contains(redacted, "<watchman:") {
		t.Fatalf("StringWithScanner failed: count=%d out=%q", count, redacted)
	}

	payload := []byte(`{"env":"prod","key":"` + secret + `","nested":["ok","` + secret + `"]}`)
	out, jsonCount, err := JSONPayload(context.Background(), sc, payload)
	if err != nil {
		t.Fatalf("JSONPayload: %v", err)
	}
	if jsonCount < 2 || strings.Contains(string(out), secret) {
		t.Fatalf("JSONPayload leaked or missed secret: count=%d out=%s", jsonCount, out)
	}

	dup := []byte(`{"key":"a","key":"b"}`)
	if _, _, err := JSONPayload(context.Background(), sc, dup); err == nil {
		t.Fatal("expected duplicate JSON keys rejected")
	}
}
