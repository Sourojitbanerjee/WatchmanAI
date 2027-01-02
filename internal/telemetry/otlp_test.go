// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
)

func TestOTLPExporterDeliversValidJSONLogs(t *testing.T) {
	t.Parallel()
	var (
		gotAuth string
		gotCT   string
		gotBody []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	ep, err := remote.NewEndpoint(remote.EndpointConfig{
		URL:                  srv.URL + "/v1/logs",
		AllowInsecureHTTP:    true,
		AllowPrivateNetworks: true,
		Timeout:              5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	exp, err := NewExporter(ExporterConfig{
		Name:     "otlp-test",
		Type:     ExporterOTLP,
		Endpoint: ep,
		Token:    "secret-otlp-token",
		Source:   "watchman-edge",
	})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	defer func() { _ = exp.Close() }()

	err = exp.Export(context.Background(), Event{
		Timestamp:     "2027-01-02T12:00:00Z",
		Category:      CategoryDecision,
		Level:         LevelWarn,
		Event:         "ssrf_blocked",
		Transport:     "http_fetch",
		Verdict:       "block",
		ReasonCode:    "ssrf_metadata",
		Target:        "http://169.254.169.254/latest/meta-data",
		Message:       "blocked metadata probe with Authorization: Bearer supersecret",
		FindingsCount: 1,
		Extra:         map[string]string{"env": "prod"},
	})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if gotAuth != "Bearer secret-otlp-token" {
		t.Fatalf("Authorization = %q, want Bearer token", gotAuth)
	}
	if gotCT != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", gotCT)
	}
	if strings.Contains(string(gotBody), "supersecret") {
		t.Fatalf("OTLP payload leaked credential: %s", string(gotBody))
	}
	var decoded otlpExportLogsRequest
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("invalid OTLP JSON: %v", err)
	}
	if len(decoded.ResourceLogs) != 1 || len(decoded.ResourceLogs[0].ScopeLogs) != 1 || len(decoded.ResourceLogs[0].ScopeLogs[0].LogRecords) != 1 {
		t.Fatalf("unexpected OTLP envelope structure: %s", string(gotBody))
	}
	rec := decoded.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	if rec.SeverityNumber != 13 || rec.SeverityText != "WARN" {
		t.Fatalf("unexpected OTLP severity: %d %s", rec.SeverityNumber, rec.SeverityText)
	}
	foundSvc := false
	for _, kv := range decoded.ResourceLogs[0].Resource.Attributes {
		if kv.Key == "service.name" && kv.Value.StringValue != nil && *kv.Value.StringValue == "watchman-edge" {
			foundSvc = true
		}
	}
	if !foundSvc {
		t.Fatalf("missing service.name=watchman-edge in OTLP resource attributes")
	}
}
