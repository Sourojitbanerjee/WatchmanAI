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
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

func TestEgressProxyValidation(t *testing.T) {
	badURLs := []string{
		"ftp://proxy.example:21",
		"http://user:pass@proxy.example:3128",
		"http://proxy.example:3128/path",
		"http://proxy.example:3128?x=1",
		"http://proxy.example:99999",
		"http://",
	}
	for _, raw := range badURLs {
		cfg := config.Defaults()
		cfg.ForwardProxy.Enabled = true
		cfg.ForwardProxy.Listen = "127.0.0.1:8888"
		cfg.ForwardProxy.EgressProxy = raw
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected validation error for egress_proxy=%q, got nil", raw)
		}
	}

	okCfg := config.Defaults()
	okCfg.ForwardProxy.Enabled = true
	okCfg.ForwardProxy.Listen = "127.0.0.1:8888"
	okCfg.ForwardProxy.EgressProxy = "http://10.0.0.5:3128"
	okCfg.ForwardProxy.EgressProxyAllowPrivate = true
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("expected valid egress_proxy config, got %v", err)
	}
}

func TestEgressProxyHTTPForwardAndNoDirectFallback(t *testing.T) {
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originHits.Add(1)
		_, _ = w.Write([]byte("direct-origin"))
	}))
	defer origin.Close()

	var parentHits atomic.Int32
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parentHits.Add(1)
		_, _ = fmt.Fprintf(w, "via-parent:%s", r.RequestURI)
	}))
	defer parent.Close()

	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.ForwardProxy.EgressProxy = parent.URL
	cfg.ForwardProxy.EgressProxyAllowPrivate = true
	cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
	cfg.DNS.HostOverrides = map[string][]string{"target.fixture": {"127.0.0.1"}}
	cfg.APIAllowlist = nil
	cfg.TrustedDomains = []string{"target.fixture"}

	sc, err := scanner.New(cfg)
	if err != nil {
		t.Fatalf("scanner.New: %v", err)
	}
	defer sc.Close()

	px, err := New(cfg, sc, nil)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	// 1. Forward HTTP routes through parent proxy.
	originPort := strings.TrimPrefix(origin.URL, "http://127.0.0.1:")
	targetURL := "http://target.fixture:" + originPort + "/hello"
	req := httptest.NewRequest(http.MethodGet, targetURL, nil)
	rec := httptest.NewRecorder()
	px.handleForwardHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("forward via parent status=%d body=%s", rec.Code, rec.Body.String())
	}
	if parentHits.Load() != 1 || originHits.Load() != 0 {
		t.Fatalf("expected parent=1 origin=0, got parent=%d origin=%d", parentHits.Load(), originHits.Load())
	}

	// 2. When parent goes down, Watchman fails closed with NO direct fallback!
	parent.Close()
	rec2 := httptest.NewRecorder()
	px.handleForwardHTTP(rec2, httptest.NewRequest(http.MethodGet, targetURL, nil))
	if rec2.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on dead parent proxy, got %d body=%s", rec2.Code, rec2.Body.String())
	}
	if got := rec2.Header().Get(blockreason.HeaderReason); got != string(blockreason.EgressProxyFailed) {
		t.Fatalf("expected reason=%q, got %q", blockreason.EgressProxyFailed, got)
	}
	if originHits.Load() != 0 {
		t.Fatalf("SECURITY VIOLATION: direct fallback hit origin (%d times)", originHits.Load())
	}
}

func TestEgressProxyConnectTunnelAndMetadataBlock(t *testing.T) {
	// Metadata parent proxy is ALWAYS rejected even with egress_proxy_allow_private=true.
	_, err := dialViaEgressProxy(context.Background(), nil, config.ForwardProxy{
		EgressProxy:             "http://169.254.169.254:3128",
		EgressProxyAllowPrivate: true,
	}, "example.com:443", 0, nil)
	if err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("expected metadata block for parent proxy, got %v", err)
	}

	// Private parent proxy rejected when allow_private=false.
	_, err = dialViaEgressProxy(context.Background(), nil, config.ForwardProxy{
		EgressProxy:             "http://127.0.0.1:3128",
		EgressProxyAllowPrivate: false,
	}, "example.com:443", 0, nil)
	if err == nil || !strings.Contains(err.Error(), "egress_proxy_allow_private") {
		t.Fatalf("expected private block for parent proxy, got %v", err)
	}

	// Working parent CONNECT tunnel.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		conn, aerr := echoLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	parentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen parent: %v", err)
	}
	defer parentLn.Close()
	go func() {
		c, aerr := parentLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, rerr := http.ReadRequest(br)
		if rerr != nil || req.Method != http.MethodConnect {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			return
		}
		up, derr := net.Dial("tcp", echoLn.Addr().String())
		if derr != nil {
			_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() { _, _ = io.Copy(up, br) }()
		_, _ = io.Copy(c, up)
	}()

	tun, err := dialViaEgressProxy(context.Background(), nil, config.ForwardProxy{
		EgressProxy:             "http://" + parentLn.Addr().String(),
		EgressProxyAllowPrivate: true,
	}, "echo.internal:443", 0, nil)
	if err != nil {
		t.Fatalf("dialViaEgressProxy: %v", err)
	}
	defer tun.Close()
	_, _ = tun.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(tun, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tunnel echo mismatch: %q err=%v", string(buf), err)
	}
}
