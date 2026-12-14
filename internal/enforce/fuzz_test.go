// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package enforce_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
)

func FuzzAdminAPIDecoding(f *testing.F) {
	f.Add("/api/v1/killswitch", `{"active":true,"scope":"global"}`)
	f.Add("/api/v1/containment/contain", `{"scope":"session","target":"s1","tier":"hard"}`)
	f.Add("/api/v1/approvals/apv_123/approve", `{"approver":"ops","reason":"ok"}`)
	f.Add("/api/v1/killswitch", `{"active":true,"active":false}`)

	cfg := config.Defaults()
	cfg.KillSwitch.APIToken = "fuzz-admin-token"
	eng, err := enforce.New(cfg, enforce.Options{})
	if err != nil {
		f.Fatal(err)
	}
	h := enforce.NewAdminHandler(eng)

	f.Fuzz(func(_ *testing.T, path string, body string) {
		if strings.ContainsAny(path, "\r\n\x00 ") || !strings.HasPrefix(path, "/") {
			path = "/api/v1/killswitch"
		}
		req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body))
		if err != nil {
			return
		}
		req.RemoteAddr = "127.0.0.1:9999"
		req.Header.Set("Authorization", "Bearer fuzz-admin-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	})
}
