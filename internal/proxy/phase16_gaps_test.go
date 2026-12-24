// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	gobwasutil "github.com/gobwas/ws/wsutil"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

func TestPhase16T08KillSwitchClosesActiveConnectTunnel(t *testing.T) {
	t.Parallel()

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer upLn.Close()
	_, upPort, _ := net.SplitHostPort(upLn.Addr().String())
	accepted := make(chan struct{}, 1)
	go func() {
		conn, aerr := upLn.Accept()
		if aerr != nil {
			return
		}
		accepted <- struct{}{}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()

	p, _ := newProxyForTest(t, func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"kill.example"}
		cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
		cfg.DNS.HostOverrides = map[string][]string{"kill.example": {"127.0.0.1"}}
		cfg.ForwardProxy.SNIVerification = phase16BoolPtr(false)
		cfg.ForwardProxy.SNIRequireTLS = false
	})
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	const sessID = "sess-kill-tunnel-01"
	conn, err := net.Dial("tcp", strings.TrimPrefix(proxySrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT kill.example:%s HTTP/1.1\r\nHost: kill.example:%s\r\nX-Watchman-Session-Token: %s\r\n\r\n", upPort, upPort, sessID)
	br := bufio.NewReader(conn)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status=%q", status)
	}
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil || line == "\r\n" {
			break
		}
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream CONNECT not established")
	}

	closed, err := p.Engine.KillSwitch.KillSession(sessID, "phase16-test", "active tunnel kill")
	if err != nil || closed < 1 {
		t.Fatalf("KillSession closed=%d err=%v, want >=1", closed, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("active CONNECT tunnel remained readable after KillSession")
	}
}

func TestPhase16T08KillSwitchStopsActiveSSEWithEvidence(t *testing.T) {
	t.Parallel()

	const sessID = "sess-kill-sse-01"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: safe-first-event\n\n")
		if fl != nil {
			fl.Flush()
		}
		<-r.Context().Done()
	}))
	defer up.Close()

	ev := &capturedEvidence{}
	p, _ := newProxyForTest(t, func(cfg *config.Config) {
		cfg.SSRF.AllowPrivateIPs = true
		cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
		cfg.ResponseScanning.Action = config.ActionBlock
	}, WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, up.URL+"/sse", nil)
	req.Header.Set("X-Watchman-Session-Token", sessID)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET SSE through proxy: %v", err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	first, err := br.ReadString('\n')
	if err != nil || !strings.Contains(first, "safe-first-event") {
		t.Fatalf("first SSE line=%q err=%v", first, err)
	}
	if blank, err := br.ReadString('\n'); err != nil || strings.TrimSpace(blank) != "" {
		t.Fatalf("expected event terminator, got %q err=%v", blank, err)
	}

	closed, err := p.Engine.KillSwitch.KillSession(sessID, "phase16-test", "active SSE kill")
	if err != nil || closed < 1 {
		t.Fatalf("KillSession closed=%d err=%v, want >=1", closed, err)
	}
	readDone := make(chan error, 1)
	go func() {
		_, rerr := br.ReadString('\n')
		readDone <- rerr
	}()
	select {
	case rerr := <-readDone:
		if rerr == nil {
			t.Fatal("active SSE stream remained readable after KillSession")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active SSE stream did not stop promptly after KillSession")
	}

	rec := ev.waitFor(t, 2*time.Second, func(e decision.EvidenceInput) bool {
		return e.EventType == "http_response" &&
			e.Decision.Metadata["stream_cancelled"] == "true" &&
			e.Decision.Metadata["partial_forwarded"] == "true"
	})
	if rec.Outcome != "execution_failed" {
		t.Fatalf("SSE cancel outcome=%q, want execution_failed", rec.Outcome)
	}
}

func TestPhase16T08KillSwitchClosesActiveWebSocketWithEvidence(t *testing.T) {
	t.Parallel()

	const sessID = "sess-kill-ws-01"
	up := startWSUpstream(t, func(conn net.Conn) {
		_ = gobwasutil.WriteServerText(conn, []byte("hello-safe"))
		time.Sleep(10 * time.Second)
	})
	ev := &capturedEvidence{}
	p, _ := newProxyForTest(t, wsFixtureConfig, WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")
	upURL, _ := url.Parse(up.URL)
	dialer := ws.Dialer{
		NetDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, proxyAddr)
		},
		Header: ws.HandshakeHeaderHTTP(http.Header{"X-Watchman-Session-Token": []string{sessID}}),
	}
	conn, br, _, err := dialer.Dial(t.Context(), "ws://ws.fixture:"+upURL.Port()+"/socket")
	if err != nil {
		t.Fatalf("WS proxy dial: %v", err)
	}
	defer conn.Close()
	if br != nil {
		conn = &bufferedConn{Conn: conn, r: br}
	}
	if got, err := wsReadText(conn); err != nil || got != "hello-safe" {
		t.Fatalf("first WS frame=%q err=%v", got, err)
	}

	closed, err := p.Engine.KillSwitch.KillSession(sessID, "phase16-test", "active WS kill")
	if err != nil || closed < 1 {
		t.Fatalf("KillSession closed=%d err=%v, want >=1", closed, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := wsReadText(conn); err == nil {
		t.Fatal("active WebSocket remained readable after KillSession")
	}

	rec := ev.waitFor(t, 2*time.Second, func(e decision.EvidenceInput) bool {
		return e.EventType == "websocket_stream" &&
			e.Decision.Metadata["stream_cancelled"] == "true" &&
			e.Decision.Metadata["partial_forwarded"] == "true"
	})
	if rec.Outcome != "execution_failed" {
		t.Fatalf("WS cancel outcome=%q, want execution_failed", rec.Outcome)
	}
}
