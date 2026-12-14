// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
)

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

type countingExporter struct {
	mu    sync.Mutex
	n     int
	err   error
	delay time.Duration
	got   []Event
}

func (c *countingExporter) Name() string { return "counting" }
func (c *countingExporter) Export(_ context.Context, ev Event) error {
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	c.n++
	c.got = append(c.got, ev)
	return nil
}
func (c *countingExporter) Close() error { return nil }
func (c *countingExporter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func testEndpoint(t *testing.T, srv *httptest.Server) *remote.Endpoint {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	ep, err := remote.NewEndpoint(remote.EndpointConfig{
		URL:                  srv.URL,
		AllowPrivateNetworks: true,
		RootCAs:              pool,
		Timeout:              2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

func TestWebhookExporterAuthenticationAndTLS(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	exp, err := NewExporter(ExporterConfig{Name: "webhook", Type: ExporterWebhook, Endpoint: testEndpoint(t, srv), Token: "secret-token"})
	if err != nil {
		t.Fatal(err)
	}
	ev := Event{Category: CategoryDecision, Level: LevelWarn, Event: "blocked", Message: "denied"}.Sanitize()
	if err := exp.Export(testContext(t), ev); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret-token" {
		t.Fatalf("unexpected auth header %q", gotAuth)
	}
	if gotBody["category"] != CategoryDecision {
		t.Fatalf("event body not delivered: %+v", gotBody)
	}

	badEP, err := remote.NewEndpoint(remote.EndpointConfig{URL: srv.URL, AllowPrivateNetworks: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	badExp, err := NewExporter(ExporterConfig{Name: "webhook", Type: ExporterWebhook, Endpoint: badEP})
	if err != nil {
		t.Fatal(err)
	}
	if err := badExp.Export(testContext(t), ev); err == nil {
		t.Fatal("TLS verification failure must surface as an export error")
	}
}

func TestSplunkExporterPayload(t *testing.T) {
	var auth string
	var body map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_, _ = w.Write([]byte(`{"text":"Success","code":0}`))
	}))
	defer srv.Close()
	exp, err := NewExporter(ExporterConfig{
		Name: "splunk", Type: ExporterSplunk, Endpoint: testEndpoint(t, srv), Token: "hec-token",
		Index: "watchman", Sourcetype: "watchman:telemetry", Source: "watchman",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Export(testContext(t), Event{Category: CategoryDecision, Event: "allowed", Level: LevelInfo}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if auth != "Splunk hec-token" {
		t.Fatalf("unexpected HEC auth header %q", auth)
	}
	if body["sourcetype"] != "watchman:telemetry" || body["index"] != "watchman" {
		t.Fatalf("unexpected HEC payload: %+v", body)
	}
}

func TestElasticExporterBulkPayload(t *testing.T) {
	var contentType string
	var lines []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contentType = r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			lines = append(lines, l)
		}
		_, _ = w.Write([]byte(`{"took":1,"errors":false}`))
	}))
	defer srv.Close()
	exp, err := NewExporter(ExporterConfig{Name: "elastic", Type: ExporterElastic, Endpoint: testEndpoint(t, srv), Index: "watchman"})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Export(testContext(t), Event{Category: CategoryEvidence, Event: "recorded", Level: LevelInfo}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if contentType != "application/x-ndjson" {
		t.Fatalf("unexpected content type %q", contentType)
	}
	if len(lines) != 2 || !strings.Contains(lines[0], `"_index":"watchman"`) {
		t.Fatalf("unexpected bulk payload: %+v", lines)
	}
}

func TestElasticBulkItemErrorsAreReported(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"took":1,"errors":true}`))
	}))
	defer srv.Close()
	exp, err := NewExporter(ExporterConfig{Name: "elastic", Type: ExporterElastic, Endpoint: testEndpoint(t, srv)})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Export(testContext(t), Event{Category: CategoryEvidence, Event: "x", Level: LevelInfo}.Sanitize()); err == nil {
		t.Fatal("bulk item errors must be reported")
	}
}

func TestSyslogExporterUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	exp, err := NewExporter(ExporterConfig{
		Name: "syslog", Type: ExporterSyslog,
		SyslogNetwork: "udp", SyslogAddress: pc.LocalAddr().String(), SyslogTag: "watchman",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Export(testContext(t), Event{Category: CategoryKillSwitch, Event: "activated", Level: LevelError}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	msg := string(buf[:n])
	if !strings.HasPrefix(msg, "<11>1 ") {
		t.Fatalf("unexpected syslog PRI/version: %q", msg)
	}
	if !strings.Contains(msg, "watchman") || !strings.Contains(msg, `"event":"activated"`) {
		t.Fatalf("syslog payload missing fields: %q", msg)
	}
}

func TestRunnerRetriesThenReportsFailure(t *testing.T) {
	exp := &countingExporter{err: errors.New("receiver down")}
	runner, err := NewRunner(RunnerOptions{Exporter: exp, MaxRetries: 2, InitialBackoff: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	runner.Start()
	runner.Emit(Event{Category: CategorySystem, Level: LevelInfo, Event: "x"})
	if err := runner.Close(testContext(t)); err != nil {
		t.Fatal(err)
	}
	stats := runner.Stats()
	if stats.Failed != 1 || stats.Exported != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats.LastError == "" {
		t.Fatal("last error was not recorded")
	}
}

func TestRunnerQueueDropIsCounted(t *testing.T) {
	runner, err := NewRunner(RunnerOptions{Exporter: &countingExporter{}, QueueSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !runner.Emit(Event{Category: CategorySystem, Level: LevelInfo, Event: "a"}) {
		t.Fatal("first emit rejected")
	}
	if runner.Emit(Event{Category: CategorySystem, Level: LevelInfo, Event: "b"}) {
		t.Fatal("second emit should be dropped when full")
	}
	if runner.Stats().Dropped != 1 {
		t.Fatalf("drop not counted: %+v", runner.Stats())
	}
}

func TestRunnerDeduplicatesEvents(t *testing.T) {
	exp := &countingExporter{}
	runner, err := NewRunner(RunnerOptions{Exporter: exp})
	if err != nil {
		t.Fatal(err)
	}
	runner.Start()
	ev := Event{Category: CategoryDecision, Level: LevelInfo, Event: "allowed", Timestamp: "2026-01-01T00:00:00Z"}
	runner.Emit(ev)
	runner.Emit(ev)
	if err := runner.Close(testContext(t)); err != nil {
		t.Fatal(err)
	}
	stats := runner.Stats()
	if stats.Exported != 1 || stats.Duplicates != 1 {
		t.Fatalf("dedupe failed: %+v", stats)
	}
}

func TestRunnerCloseDrainsQueue(t *testing.T) {
	exp := &countingExporter{delay: 2 * time.Millisecond}
	runner, err := NewRunner(RunnerOptions{Exporter: exp, QueueSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	runner.Start()
	for i := 0; i < 5; i++ {
		runner.Emit(Event{Category: CategorySystem, Level: LevelInfo, Event: "drain", Message: string(rune('a' + i))})
	}
	if err := runner.Close(testContext(t)); err != nil {
		t.Fatal(err)
	}
	if exp.count() != 5 {
		t.Fatalf("drained %d events, want 5", exp.count())
	}
}
