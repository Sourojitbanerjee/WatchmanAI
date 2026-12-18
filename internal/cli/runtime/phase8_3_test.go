// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestAdminClientAllowsLoopbackButBlocksMetadataAndRedirects(t *testing.T) {
	t.Setenv(config.EnvKillSwitchAPIToken, "test-admin-token")

	var redirectHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		_, _ = w.Write([]byte(`{"ok":false}`))
	}))
	defer target.Close()

	var api *httptest.Server
	api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, target.URL+"/stolen", http.StatusFound)
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer api.Close()

	client, _, err := resolveAdminClient(adminClientOpts{APIURL: api.URL})
	if err != nil {
		t.Fatalf("resolveAdminClient loopback: %v", err)
	}
	if tr, ok := client.http.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("admin client transport must disable environment proxies: %#v", client.http.Transport)
	}
	if _, _, err := client.doJSON(t.Context(), http.MethodGet, "/redirect", nil); err == nil ||
		!strings.Contains(err.Error(), "admin API redirects are disabled") {
		t.Fatalf("redirect did not fail closed: %v", err)
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("redirect target received %d requests", redirectHits.Load())
	}
	body, status, err := client.doJSON(t.Context(), http.MethodGet, "/ok", nil)
	if err != nil || status != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("loopback admin API request failed: status=%d err=%v body=%s", status, err, body)
	}

	metaClient, _, err := resolveAdminClient(adminClientOpts{APIURL: "http://169.254.169.254/latest/meta-data/"})
	if err != nil {
		t.Fatalf("resolveAdminClient metadata: %v", err)
	}
	if _, _, err := metaClient.doJSON(t.Context(), http.MethodGet, "/", nil); err == nil ||
		!strings.Contains(strings.ToLower(err.Error()), "blocked") {
		t.Fatalf("metadata destination was not blocked: %v", err)
	}

	// IPv6 unspecified and link-local metadata must be rejected too.
	for _, raw := range []string{"http://[::]/", "http://[fe80::1]/"} {
		c, _, err := resolveAdminClient(adminClientOpts{APIURL: raw})
		if err != nil {
			t.Fatalf("resolveAdminClient %s: %v", raw, err)
		}
		if _, _, err := c.doJSON(t.Context(), http.MethodGet, "/", nil); err == nil {
			t.Fatalf("special-purpose admin destination %s was not blocked", raw)
		}
	}
}
