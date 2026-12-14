// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
)

func recordPayload(t *testing.T) []byte {
	t.Helper()
	rec, err := sink.RecordFromEntry(testEntries(t, 2)[0])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestFetchRecordsJSONLAndArray(t *testing.T) {
	entries := testEntries(t, 2)
	var records []sink.Record
	for _, e := range entries {
		rec, err := sink.RecordFromEntry(e)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		for _, rec := range records {
			raw, _ := json.Marshal(rec)
			_, _ = w.Write(append(raw, '\n'))
		}
	}))
	defer srv.Close()

	got, err := FetchRecords(context.Background(), FetchConfig{
		Endpoint:    testEndpoint(t, srv, time.Second),
		BearerToken: "token",
	})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 records, got %d", len(got))
	}

	array := make([]json.RawMessage, 0, len(records))
	for _, rec := range records {
		raw, _ := json.Marshal(rec)
		array = append(array, raw)
	}
	body, _ := json.Marshal(array)
	parsed, err := ParseRecords(body, 10)
	if err != nil || len(parsed) != 2 {
		t.Fatalf("array parse failed: %v (%d)", err, len(parsed))
	}
	if _, err := ParseRecords(body, 1); err == nil {
		t.Fatal("record cap not enforced")
	}
}

func TestFetchAuthenticationFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, err := FetchRecords(context.Background(), FetchConfig{Endpoint: testEndpoint(t, srv, time.Second), BearerToken: "wrong"})
	if err == nil {
		t.Fatal("authentication failure must return an error")
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatalf("error leaked the token: %v", err)
	}
}

func TestFetchMalformedAndOversizedResponses(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"empty": func(w http.ResponseWriter, r *http.Request) {},
		"text":  func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not-json")) },
		"duplicate_keys": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"schema_version":1,"schema_version":1}`))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(h)
			defer srv.Close()
			if _, err := FetchRecords(context.Background(), FetchConfig{Endpoint: testEndpoint(t, srv, time.Second)}); err == nil {
				t.Fatalf("%s: expected an error", name)
			}
		})
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 4096)))
	}))
	defer srv.Close()
	if _, err := FetchRecords(context.Background(), FetchConfig{Endpoint: testEndpoint(t, srv, time.Second), MaxBytes: 64}); err == nil {
		t.Fatal("oversized response not rejected")
	}
}

func TestFetchRedirectRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/records", http.StatusFound)
	}))
	defer srv.Close()
	if _, err := FetchRecords(context.Background(), FetchConfig{Endpoint: testEndpoint(t, srv, time.Second)}); err == nil {
		t.Fatal("cross-origin redirect must be refused")
	}
}

func TestFetchTLSVerificationRequired(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	ep, err := NewEndpoint(EndpointConfig{URL: srv.URL, AllowPrivateNetworks: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FetchRecords(context.Background(), FetchConfig{Endpoint: ep}); err == nil {
		t.Fatal("untrusted TLS certificate must be rejected")
	}
}

func TestFetchRejectsTamperedRecords(t *testing.T) {
	raw := recordPayload(t)
	var rec sink.Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rec.EntryHash = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	tampered, _ := json.Marshal(rec)
	if _, err := ParseRecords(tampered, 10); err == nil {
		t.Fatal("tampered record accepted")
	}
}

func TestLoadRecordsPathOffline(t *testing.T) {
	raw := recordPayload(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "remote.jsonl")
	if err := os.WriteFile(file, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	recs, err := LoadRecordsPath(dir, 10)
	if err != nil || len(recs) != 1 {
		t.Fatalf("load dir: %v (%d)", err, len(recs))
	}
	recs, err = LoadRecordsPath(file, 10)
	if err != nil || len(recs) != 1 {
		t.Fatalf("load file: %v (%d)", err, len(recs))
	}
	// A zero limit means "use the default", not "load nothing".
	recs, err = LoadRecordsPath(file, 0)
	if err != nil || len(recs) != 1 {
		t.Fatalf("load file with default limit: %v (%d)", err, len(recs))
	}

	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(file, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := LoadRecordsPath(link, 10); err == nil {
		t.Fatal("symlink path accepted")
	}
	if _, err := LoadRecordsPath(filepath.Join(dir, "missing.jsonl"), 10); err == nil {
		t.Fatal("missing path accepted")
	}
}

func TestRedirectThatChangesMethodIsRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, "/moved", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	s := newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)
	rec, err := sink.RecordFromEntry(testEntries(t, 1)[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deliver(context.Background(), rec); err == nil {
		t.Fatal("redirect that changes POST to GET must be refused")
	}
}
