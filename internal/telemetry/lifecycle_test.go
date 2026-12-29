// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

type recordingExporter struct {
	name   string
	mu     sync.Mutex
	events []Event
	closed bool
}

func (e *recordingExporter) Name() string { return e.name }

func (e *recordingExporter) Export(_ context.Context, ev Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
	return nil
}

func (e *recordingExporter) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	return nil
}

func (e *recordingExporter) snapshot() ([]Event, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Event, len(e.events))
	copy(out, e.events)
	return out, e.closed
}

func TestFromConfigDisabledAndNilSafety(t *testing.T) {
	t.Parallel()

	if tel, err := FromConfig(nil); err != nil || tel != nil {
		t.Fatalf("FromConfig(nil) = (%v, %v), want (nil, nil)", tel, err)
	}
	cfg := config.Defaults()
	if tel, err := FromConfig(cfg); err != nil || tel != nil {
		t.Fatalf("FromConfig(default disabled) = (%v, %v), want (nil, nil)", tel, err)
	}

	// Nil receiver operations must be safe no-ops.
	var nilTel *Telemetry
	if err := nilTel.Start(); err != nil {
		t.Fatalf("nil Start: %v", err)
	}
	nilTel.Emit(Event{Category: CategorySystem, Level: LevelInfo, Event: "noop"})
	nilTel.ObserveDecision(decisionBlock(), time.Millisecond)
	nilTel.RecordEvidence("BLOCK")
	nilTel.SetActiveSessions(3)
	_ = nilTel.Stats()
	if err := nilTel.Close(context.Background()); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
}

func TestMetricsLoopbackValidationEdgeCases(t *testing.T) {
	t.Parallel()

	bad := []struct {
		name        string
		listen      string
		token       string
		allowRemote bool
	}{
		{"wildcard without token", ":9090", "", false},
		{"wildcard with token no opt-in", ":9090", "tok", false},
		{"ipv4 all without token", "0.0.0.0:9090", "", true},
		{"ipv6 all without token", "[::]:9090", "", true},
		{"ipv6 all no opt-in", "[::]:9090", "tok", false},
		{"ipv6 link-local without token", "[fe80::1]:9090", "", true},
		{"ipv6 unbracketed", "::1:9090", "", false},
		{"missing port", "127.0.0.1", "", false},
		{"empty port", "127.0.0.1:", "", false},
		{"non-numeric port", "127.0.0.1:http", "", false},
		{"out-of-range port", "127.0.0.1:70000", "", false},
		{"spoofed loopback domain", "localhost.evil.com:9090", "", true},
		{"spoofed ip domain", "127.0.0.1.evil.com:9090", "", true},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(Options{MetricsListen: tc.listen, MetricsToken: tc.token, AllowRemote: tc.allowRemote}); err == nil {
				t.Fatalf("expected error for listen=%q tokenSet=%v allowRemote=%v", tc.listen, tc.token != "", tc.allowRemote)
			}
		})
	}

	good := []string{
		"127.0.0.1:0",
		"[::1]:0",
		"localhost:0",
		"LOCALHOST:0",
		"[::ffff:127.0.0.1]:0",
	}
	for _, addr := range good {
		if !isLoopbackListen(addr) {
			t.Errorf("isLoopbackListen(%q) = false, want true", addr)
		}
		tel, err := New(Options{MetricsListen: addr})
		if err != nil {
			t.Errorf("expected loopback listen %q allowed, got error: %v", addr, err)
			continue
		}
		_ = tel.Close(context.Background())
	}
	if isLoopbackListen(":9090") {
		t.Fatal("isLoopbackListen(\":9090\") = true, want false")
	}
}

func TestIsLoopbackURLRejectsSpoofedHosts(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		want bool
	}{
		{"http://127.0.0.1:9200/_bulk", true},
		{"http://localhost:8080/hook", true},
		{"http://[::1]:8080/hook", true},
		{"http://127.0.0.1.evil.com/hook", false},
		{"http://localhost.evil.com/hook", false},
		{"http://127.0.0.1@evil.com/hook", false},
		{"http://0.0.0.0:9200/_bulk", false},
		{"https://127.0.0.1:9200/_bulk", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isLoopbackURL(tc.raw); got != tc.want {
			t.Errorf("isLoopbackURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestMetricsAuthSHA256AndDefenseInDepth(t *testing.T) {
	t.Parallel()

	tel, err := New(Options{MetricsListen: "127.0.0.1:0", MetricsToken: "s3cr3t-metrics-token-xyz"})
	if err != nil {
		t.Fatal(err)
	}
	for _, auth := range []string{"", "Basic abc", "Bearer", "Bearer   ", "Bearer short", "Bearer s3cr3t-metrics-token-xy", "Bearer s3cr3t-metrics-token-xyz1"} {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		tel.handleMetrics(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("auth=%q: got %d, want 401", auth, rec.Code)
		}
	}
	// Non-GET rejected.
	postReq := httptest.NewRequest(http.MethodPost, "/metrics", nil)
	postReq.Header.Set("Authorization", "Bearer s3cr3t-metrics-token-xyz")
	postRec := httptest.NewRecorder()
	tel.handleMetrics(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /metrics got %d, want 405", postRec.Code)
	}

	// Valid bearer succeeds (and case-insensitive scheme accepted per RFC 7235).
	okReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	okReq.Header.Set("Authorization", "bearer s3cr3t-metrics-token-xyz")
	okRec := httptest.NewRecorder()
	tel.handleMetrics(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid bearer got %d, want 200", okRec.Code)
	}
	if okRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing X-Content-Type-Options: nosniff")
	}

	// Defense-in-depth: even if token were cleared after construction on a non-loopback listener, fail closed.
	unsafe := &Telemetry{Registry: NewRegistry(), listen: "0.0.0.0:9090", token: ""}
	rec := httptest.NewRecorder()
	unsafe.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("non-loopback empty token got %d, want 503", rec.Code)
	}
}

func TestMetricsListenerConnectionCap(t *testing.T) {
	t.Parallel()

	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := newLimitListener(baseLn, 2)
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	c1, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()

	s1 := <-accepted
	s2 := <-accepted
	defer func() { _ = s1.Close() }()
	defer func() { _ = s2.Close() }()

	c3, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c3.Close() }()

	select {
	case s3 := <-accepted:
		_ = s3.Close()
		t.Fatal("third connection accepted while cap=2 was saturated")
	case <-time.After(100 * time.Millisecond):
	}

	_ = s1.Close()
	select {
	case s3 := <-accepted:
		_ = s3.Close()
	case <-time.After(time.Second):
		t.Fatal("third connection not accepted after releasing a slot")
	}
}

func TestTelemetryLifecycleEmitDrainAndCleanup(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	tel, err := New(Options{
		Registry:       reg,
		MetricsListen:  "127.0.0.1:0",
		MaxConnections: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp := &recordingExporter{name: "mem"}
	runner, err := NewRunner(RunnerOptions{
		Exporter:       exp,
		Type:           "webhook",
		QueueSize:      8,
		MaxRetries:     1,
		InitialBackoff: time.Millisecond,
		MinLevel:       LevelInfo,
		Registry:       reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	tel.runners = append(tel.runners, runner)

	if err := tel.Start(); err != nil {
		t.Fatal(err)
	}
	// Start is idempotent.
	if err := tel.Start(); err != nil {
		t.Fatalf("second Start failed: %v", err)
	}

	url := tel.MetricsURL()
	addr := strings.TrimPrefix(strings.TrimSuffix(url, "/metrics"), "http://")

	tel.Emit(Event{Category: CategorySystem, Level: LevelDebug, Event: "filtered_debug"})
	tel.Emit(Event{Category: CategorySystem, Level: LevelInfo, Event: "emitted_info", Target: "https://user:pass@example.com/path"})
	tel.Emit(Event{Category: CategoryDecision, Level: LevelWarn, Event: "emitted_warn"})

	stats := tel.Stats()
	if !stats.MetricsRunning || stats.ExporterCount != 1 {
		t.Fatalf("unexpected running stats: %+v", stats)
	}

	if err := tel.Close(testContext(t)); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close is idempotent.
	if err := tel.Close(testContext(t)); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	events, closed := exp.snapshot()
	if !closed {
		t.Fatal("exporter was not closed on Telemetry.Close")
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 emitted events (debug filtered), got %d: %+v", len(events), events)
	}
	if strings.Contains(events[0].Target, "user:pass") {
		t.Fatalf("credentials leaked in emitted event target: %q", events[0].Target)
	}
	if conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("metrics listener still accepted connections after Close")
	}
}
