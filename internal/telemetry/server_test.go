// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMetricsEndpointAuthAndExposition(t *testing.T) {
	tel, err := New(Options{MetricsListen: "127.0.0.1:0", MetricsToken: "metrics-token"})
	if err != nil {
		t.Fatal(err)
	}
	if err := tel.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tel.Close(testContext(t)) }()
	url := tel.MetricsURL()
	if url == "" {
		t.Fatal("metrics URL not bound")
	}

	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated metrics request returned %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer metrics-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated request returned %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "# TYPE watchman_decisions_total counter") {
		t.Fatalf("metrics exposition incomplete: %s", string(body)[:min(len(body), 200)])
	}
}

func TestMetricsNonLoopbackRequiresTokenAndOptIn(t *testing.T) {
	if _, err := New(Options{MetricsListen: "0.0.0.0:0"}); err == nil {
		t.Fatal("non-loopback binding accepted without token")
	}
	if _, err := New(Options{MetricsListen: "0.0.0.0:0", MetricsToken: "token"}); err == nil {
		t.Fatal("non-loopback binding accepted without explicit opt-in")
	}
	if _, err := New(Options{MetricsListen: "0.0.0.0:0", MetricsToken: "token", AllowRemote: true}); err == nil {
		t.Fatal("non-loopback plaintext binding accepted without explicit AllowPlaintextRemote or TLS")
	}
	tel, err := New(Options{MetricsListen: "0.0.0.0:0", MetricsToken: "token", AllowRemote: true, AllowPlaintextRemote: true})
	if err != nil {
		t.Fatalf("explicit remote binding rejected: %v", err)
	}
	_ = tel.Close(testContext(t))
}

func TestObserveDecisionMetrics(t *testing.T) {
	reg := NewRegistry()
	tel, err := New(Options{Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	d := decisionBlock()
	tel.ObserveDecision(d, 25*time.Millisecond)
	out := reg.Render()
	for _, want := range []string{
		`watchman_decisions_total{verdict="BLOCK",transport="fetch"} 1`,
		`watchman_blocks_total{transport="fetch"} 1`,
		`watchman_inspection_duration_seconds_count{transport="fetch"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metric missing %q:\n%s", want, out)
		}
	}
}

func TestInvalidTransportCollapsesToOther(t *testing.T) {
	reg := NewRegistry()
	tel, err := New(Options{Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	tel.ObserveDecision(decisionArbitraryTransport(), time.Millisecond)
	out := reg.Render()
	if strings.Contains(out, "https://evil.example") {
		t.Fatalf("arbitrary transport leaked into labels:\n%s", out)
	}
	if !strings.Contains(out, `transport="other"`) {
		t.Fatalf("unbounded transport not collapsed:\n%s", out)
	}
}
