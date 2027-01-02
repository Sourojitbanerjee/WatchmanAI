// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

type pubRes struct{}

func (pubRes) LookupHost(_ context.Context, _ string) ([]string, error) {
	return []string{"93.184.216.34"}, nil
}

func TestScanAPIKindsAndRateLimit(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.ResponseScanning.Action = config.ActionBlock
	sc, err := scanner.NewWithOptions(cfg, scanner.Options{Resolver: pubRes{}})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	h, err := New(cfg, sc, "tok-good")
	if err != nil {
		t.Fatal(err)
	}

	post := func(tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/scan", bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:40000"
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		return rw
	}

	// SSRF metadata blocked with block-reason header.
	rw := post("tok-good", `{"kind":"url","input":{"url":"http://169.254.169.254/latest/meta-data"}}`)
	if rw.Code != http.StatusOK {
		t.Fatalf("url scan HTTP %d", rw.Code)
	}
	var resp Response
	if err := json.Unmarshal(rw.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Allowed || resp.Verdict != "block" {
		t.Fatalf("expected SSRF block, got %+v", resp)
	}

	// Control-file write blocked.
	rw = post("tok-good", `{"kind":"control_file","input":{"tool_name":"write_file","arguments":{"path":"CLAUDE.md"}}}`)
	_ = json.Unmarshal(rw.Body.Bytes(), &resp)
	if resp.Allowed {
		t.Fatalf("expected control-file block, got %+v", resp)
	}

	// Brute-force wrong bearer tokens trigger 429 rate limit.
	for i := range maxAuthFailures {
		bad := post("wrong", `{"kind":"dlp","input":{"text":"hi"}}`)
		if bad.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d got %d, want 401", i, bad.Code)
		}
	}
	limited := post("tok-good", `{"kind":"dlp","input":{"text":"hi"}}`)
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d failures, got %d", maxAuthFailures, limited.Code)
	}
}
