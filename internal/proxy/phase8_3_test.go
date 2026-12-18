// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

type phase83Evidence struct {
	mu       sync.Mutex
	entries  []decision.EvidenceInput
	failType string
}

func (r *phase83Evidence) RecordDecision(_ context.Context, ev decision.EvidenceInput) error {
	if r.failType != "" && ev.EventType == r.failType {
		return errors.New("injected evidence persistence failure")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, ev)
	return nil
}

func (r *phase83Evidence) snapshot() []decision.EvidenceInput {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]decision.EvidenceInput, len(r.entries))
	copy(out, r.entries)
	return out
}

func (r *phase83Evidence) find(eventType string, verdict decision.Verdict) (decision.EvidenceInput, bool) {
	for _, ev := range r.snapshot() {
		if ev.EventType == eventType && ev.Decision.Verdict == verdict {
			return ev, true
		}
	}
	return decision.EvidenceInput{}, false
}

func phase83FetchConfig(cfg *config.Config) {
	cfg.TrustedDomains = []string{"up.fixture", "other.fixture"}
	cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
	cfg.DNS.HostOverrides = map[string][]string{
		"up.fixture":    {"127.0.0.1"},
		"other.fixture": {"127.0.0.1"},
	}
}

func TestFetchCrossOriginRedirectEvidenceAndFinalAttribution(t *testing.T) {
	t.Parallel()

	var finalHost atomic.Value
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://other.fixture:"+mustPortFromURL(t, up.URL)+"/final", http.StatusFound)
			return
		}
		finalHost.Store(r.Host)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "final-clean-body")
	}))
	defer up.Close()
	port := mustPortFromURL(t, up.URL)

	ev := &phase83Evidence{}
	p, _ := newProxyForTest(t, phase83FetchConfig, WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	target := "http://up.fixture:" + port + "/redirect"
	resp, err := http.Get(proxySrv.URL + "/fetch?url=" + url.QueryEscape(target))
	if err != nil {
		t.Fatalf("fetch request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "final-clean-body") {
		t.Fatalf("fetch redirect status=%d body=%s", resp.StatusCode, body)
	}
	if host, _ := finalHost.Load().(string); !strings.HasPrefix(host, "other.fixture:") {
		t.Fatalf("final hop dialed host %q, want other.fixture", host)
	}

	redirectEv, ok := ev.find("fetch_redirect", decision.VerdictAllow)
	if !ok {
		t.Fatalf("missing allowed fetch_redirect evidence: %+v", ev.snapshot())
	}
	if !strings.Contains(redirectEv.Target, "other.fixture:"+port+"/final") {
		t.Fatalf("fetch_redirect target=%q, want final hop URL", redirectEv.Target)
	}
	responseEv, ok := ev.find("fetch_response", decision.VerdictAllow)
	if !ok {
		t.Fatalf("missing allowed fetch_response evidence: %+v", ev.snapshot())
	}
	if !strings.Contains(responseEv.Target, "other.fixture:"+port+"/final") {
		t.Fatalf("fetch_response target=%q, want final URL attribution", responseEv.Target)
	}
	if responseEv.Outcome != "executed" {
		t.Fatalf("fetch_response outcome=%q, want executed", responseEv.Outcome)
	}
}

func TestFetchRedirectToMetadataBlockedBeforeDial(t *testing.T) {
	t.Parallel()

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer up.Close()
	port := mustPortFromURL(t, up.URL)

	ev := &phase83Evidence{}
	p, _ := newProxyForTest(t, phase83FetchConfig, WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	target := "http://up.fixture:" + port + "/redirect"
	resp, err := http.Get(proxySrv.URL + "/fetch?url=" + url.QueryEscape(target))
	if err != nil {
		t.Fatalf("fetch request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("metadata redirect status=%d body=%s, want 403", resp.StatusCode, body)
	}
	blocked, ok := ev.find("fetch_redirect", decision.VerdictBlock)
	if !ok {
		t.Fatalf("missing blocked fetch_redirect evidence: %+v", ev.snapshot())
	}
	if blocked.Decision.ReasonCode != blockreason.SSRFMetadata {
		t.Fatalf("redirect reason=%q, want %q", blocked.Decision.ReasonCode, blockreason.SSRFMetadata)
	}
	if blocked.Outcome != "blocked" {
		t.Fatalf("redirect outcome=%q, want blocked", blocked.Outcome)
	}
}

func TestFetchRedirectEvidenceFailureFailsClosed(t *testing.T) {
	t.Parallel()

	var finalHits atomic.Int32
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://other.fixture:"+mustPortFromURL(t, up.URL)+"/final", http.StatusFound)
			return
		}
		finalHits.Add(1)
		_, _ = io.WriteString(w, "should-not-be-fetched")
	}))
	defer up.Close()
	port := mustPortFromURL(t, up.URL)

	ev := &phase83Evidence{failType: "fetch_redirect"}
	p, _ := newProxyForTest(t, phase83FetchConfig, WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	target := "http://up.fixture:" + port + "/redirect"
	resp, err := http.Get(proxySrv.URL + "/fetch?url=" + url.QueryEscape(target))
	if err != nil {
		t.Fatalf("fetch request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("redirect evidence failure status=%d body=%s, want 403", resp.StatusCode, body)
	}
	if finalHits.Load() != 0 {
		t.Fatalf("final redirect target was fetched %d times after redirect evidence failure", finalHits.Load())
	}
}

func TestForwardRedirectTargetPrevalidated(t *testing.T) {
	t.Parallel()

	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/allowed":
			http.Redirect(w, r, "http://up.fixture:"+mustPortFromURL(t, up.URL)+"/final", http.StatusFound)
		default:
			_, _ = io.WriteString(w, "final")
		}
	}))
	defer up.Close()
	port := mustPortFromURL(t, up.URL)

	ev := &phase83Evidence{}
	p, _ := newProxyForTest(t, phase83FetchConfig, WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Get("http://up.fixture:" + port + "/meta")
	if err != nil {
		t.Fatalf("forward metadata redirect request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forward metadata redirect status=%d body=%s, want 403", resp.StatusCode, body)
	}
	blocked, ok := ev.find("http_redirect", decision.VerdictBlock)
	if !ok {
		t.Fatalf("missing blocked http_redirect evidence: %+v", ev.snapshot())
	}
	if blocked.Decision.ReasonCode != blockreason.SSRFMetadata {
		t.Fatalf("forward redirect reason=%q, want %q", blocked.Decision.ReasonCode, blockreason.SSRFMetadata)
	}

	resp2, err := client.Get("http://up.fixture:" + port + "/allowed")
	if err != nil {
		t.Fatalf("forward allowed redirect request: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusFound || !strings.Contains(resp2.Header.Get("Location"), "/final") {
		t.Fatalf("allowed redirect changed behavior: status=%d location=%q body=%s", resp2.StatusCode, resp2.Header.Get("Location"), body2)
	}
	if _, ok := ev.find("http_redirect", decision.VerdictAllow); !ok {
		t.Fatalf("missing allowed http_redirect evidence: %+v", ev.snapshot())
	}
}

func TestConnectMetadataDestinationManipulationBlocked(t *testing.T) {
	t.Parallel()

	ev := &phase83Evidence{}
	p, _ := newProxyForTest(t, phase83FetchConfig, WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxySrv.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if !strings.Contains(line, "403") {
		t.Fatalf("CONNECT metadata line=%q, want 403", strings.TrimSpace(line))
	}
	foundBlock := false
	for _, e := range ev.snapshot() {
		if e.EventType == "connect" && e.Decision.Verdict == decision.VerdictBlock {
			foundBlock = true
		}
	}
	if !foundBlock {
		t.Fatalf("missing blocked CONNECT evidence: %+v", ev.snapshot())
	}
}

func TestFetchIgnoresEnvironmentProxy(t *testing.T) {
	// Not parallel: mutates proxy environment variables.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	t.Setenv("all_proxy", "http://127.0.0.1:1")

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct-without-env-proxy")
	}))
	defer up.Close()
	port := mustPortFromURL(t, up.URL)

	p, _ := newProxyForTest(t, phase83FetchConfig)
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	target := "http://up.fixture:" + port + "/body"
	resp, err := http.Get(proxySrv.URL + "/fetch?url=" + url.QueryEscape(target))
	if err != nil {
		t.Fatalf("fetch request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "direct-without-env-proxy") {
		t.Fatalf("fetch through environment proxy unexpectedly failed: status=%d body=%s", resp.StatusCode, body)
	}
}

func TestFetchUpstreamFailureFailsClosedWithoutHang(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Abruptly close after accepting to simulate upstream failure.
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := newProxyForTest(t, phase83FetchConfig)
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	client := &http.Client{Timeout: 3 * time.Second}
	for i := 0; i < 2; i++ {
		target := "http://up.fixture:" + port + "/body"
		resp, err := client.Get(proxySrv.URL + "/fetch?url=" + url.QueryEscape(target))
		if err != nil {
			t.Fatalf("fetch failure request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("upstream failure status=%d, want 502", resp.StatusCode)
		}
	}
}
