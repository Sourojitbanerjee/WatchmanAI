// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/certgen"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

type phase16FailingEvidence struct{}

func (phase16FailingEvidence) RecordDecision(context.Context, decision.EvidenceInput) error {
	return errors.New("simulated evidence store failure")
}

func phase16BoolPtr(v bool) *bool { return &v }

func phase16CertCache(t *testing.T) (*certgen.CertCache, *x509.Certificate) {
	t.Helper()
	caCert, caKey, _, err := certgen.GenerateCA("Watchman Phase16 Test CA", time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	cc, err := certgen.NewCertCache(caCert, caKey, time.Hour, 32)
	if err != nil {
		t.Fatalf("NewCertCache: %v", err)
	}
	return cc, caCert
}

// TestPhase16OpaqueConnectLabelsInspectionScopeAndDoesNotInspectPayload verifies
// that with TLS interception disabled CONNECT explicitly records destination-only
// inspection and relays an opaque payload without payload inspection.
func TestPhase16OpaqueConnectLabelsInspectionScopeAndDoesNotInspectPayload(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	payload := "AKIAIOSFODNN7EXAMPLE-inside-opaque-tls"
	received := make(chan string, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, len(payload))
		n, _ := io.ReadFull(conn, buf)
		received <- string(buf[:n])
		_, _ = conn.Write([]byte("relayed"))
	}()

	ev := &recordingEvidence{}
	p, _ := newProxyForTest(t, func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"opaque.example"}
		cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
		cfg.DNS.HostOverrides = map[string][]string{"opaque.example": {"127.0.0.1"}}
		cfg.ForwardProxy.SNIVerification = phase16BoolPtr(false)
		cfg.TLSInterception.Enabled = false
	}, WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(proxySrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT opaque.example:%s HTTP/1.1\r\nHost: opaque.example:%s\r\n\r\n", port, port)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status=%q err=%v", status, err)
	}
	scopeHeader := ""
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil || line == "\r\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "x-watchman-inspection-scope:") {
			scopeHeader = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}
	if scopeHeader != "opaque_connect" {
		t.Fatalf("X-Watchman-Inspection-Scope=%q, want opaque_connect", scopeHeader)
	}

	// A secret-like string inside the opaque tunnel must pass through untouched:
	// Watchman can enforce destination policy only when interception is disabled.
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	reply := make([]byte, 7)
	if _, err := io.ReadFull(br, reply); err != nil || string(reply) != "relayed" {
		t.Fatalf("opaque tunnel reply=%q err=%v", reply, err)
	}
	if got := <-received; got != payload {
		t.Fatalf("upstream received %q, want opaque payload", got)
	}

	found := false
	for _, rec := range ev.Snapshot() {
		if rec.EventType == "connect" {
			found = true
			if rec.Decision.Metadata["inspection_scope"] != "opaque_connect" ||
				rec.Decision.Metadata["payload_inspection"] != "unavailable" {
				t.Fatalf("CONNECT evidence did not label unavailable payload inspection: %+v", rec.Decision.Metadata)
			}
		}
	}
	if !found {
		t.Fatal("missing CONNECT evidence record")
	}
}

func TestPhase16TLSHandshakeFailureFailsClosed(t *testing.T) {
	t.Parallel()

	cc, _ := phase16CertCache(t)
	upstreamConn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer upstreamConn.Close()
	_, upPort, _ := net.SplitHostPort(upstreamConn.Addr().String())
	var upstreamAccepted atomic.Int64
	go func() {
		for {
			c, aerr := upstreamConn.Accept()
			if aerr != nil {
				return
			}
			upstreamAccepted.Add(1)
			_ = c.Close()
		}
	}()

	ev := &recordingEvidence{}
	p, _ := newProxyForTest(t, func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"tls.example.com"}
		cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
		cfg.DNS.HostOverrides = map[string][]string{"tls.example.com": {"127.0.0.1"}}
		cfg.ForwardProxy.SNIVerification = phase16BoolPtr(false)
		cfg.ForwardProxy.SNIRequireTLS = false
		cfg.TLSInterception.Enabled = true
		cfg.TLSInterception.CACertPath = "/unused/test-ca.pem"
		cfg.TLSInterception.CAKeyPath = "/unused/test-ca-key.pem"
	}, WithCertCache(cc), WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(proxySrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT tls.example.com:%s HTTP/1.1\r\nHost: tls.example.com:%s\r\n\r\n", upPort, upPort)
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
	_, _ = conn.Write([]byte("this is not a TLS ClientHello\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.ReadAll(br)
	if upstreamAccepted.Load() != 0 {
		t.Fatalf("malformed TLS handshake reached upstream %d times", upstreamAccepted.Load())
	}

	deadline := time.Now().Add(2 * time.Second)
	found := false
	for time.Now().Before(deadline) {
		for _, rec := range ev.Snapshot() {
			if rec.EventType == "tls_handshake_failed" && !rec.Decision.Allowed &&
				rec.Decision.ReasonCode == "tls_handshake_failed" {
				found = true
			}
		}
		if found {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !found {
		t.Fatalf("missing blocked tls_handshake_failed evidence: %+v", ev.Snapshot())
	}
}

func TestPhase16TLSUpstreamCertificateValidationFailure(t *testing.T) {
	t.Parallel()

	cc, caCert := phase16CertCache(t)
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Errorf("upstream handler must not run when its certificate is untrusted")
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)
	upPort := upURL.Port()

	// Deliberately do NOT add the httptest certificate to UpstreamRootCAs.
	ev := &recordingEvidence{}
	p, _ := newProxyForTest(t, func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"tls.example.com"}
		cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
		cfg.DNS.HostOverrides = map[string][]string{"tls.example.com": {"127.0.0.1"}}
		cfg.TLSInterception.Enabled = true
		cfg.TLSInterception.CACertPath = "/unused/test-ca.pem"
		cfg.TLSInterception.CAKeyPath = "/unused/test-ca-key.pem"
	}, WithCertCache(cc), WithEvidenceRecorder(ev))
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	clientPool := x509.NewCertPool()
	clientPool.AddCert(caCert)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           func(*http.Request) (*url.URL, error) { return url.Parse(proxySrv.URL) },
		TLSClientConfig: &tls.Config{RootCAs: clientPool, ServerName: "tls.example.com"},
	}}
	resp, err := client.Get("https://tls.example.com:" + upPort + "/ok")
	if err != nil {
		t.Fatalf("MITM client request failed before Watchman could return TLS validation block: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502 for untrusted upstream certificate", resp.StatusCode)
	}

	found := false
	for _, rec := range ev.Snapshot() {
		if rec.EventType == "https_upstream_tls_failed" && !rec.Decision.Allowed &&
			rec.Decision.ReasonCode == "tls_validation_failed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing blocked upstream TLS validation evidence: %+v", ev.Snapshot())
	}
}

func TestPhase16ConnectFailsClosedWhenEvidenceFails(t *testing.T) {
	t.Parallel()
	p, _ := newProxyForTest(t, func(cfg *config.Config) {
		cfg.TLSInterception.Enabled = false
	}, WithEvidenceRecorder(phase16FailingEvidence{}))
	req := httptest.NewRequest(http.MethodConnect, "/", nil)
	req.Host = "example.com:443"
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK || rec.Code == 0 {
		t.Fatalf("CONNECT must fail closed on evidence failure, got %d", rec.Code)
	}
	if rec.Header().Get("X-Watchman-Block-Reason") != "evidence_failure" {
		t.Fatalf("expected evidence_failure header, got %q body=%s", rec.Header().Get("X-Watchman-Block-Reason"), rec.Body.String())
	}
}

func TestPhase16UpdateConfigRejectsUnsafeTLSInterceptionChanges(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.TLSInterception.Enabled = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, sc, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	candidate := cfg.Clone()
	candidate.TLSInterception.Enabled = true
	candidate.TLSInterception.CACertPath = "/nonexistent/ca.pem"
	candidate.TLSInterception.CAKeyPath = "/nonexistent/ca-key.pem"
	if err := p.UpdateConfig(candidate, nil); err == nil || !strings.Contains(err.Error(), "requires restart") {
		t.Fatalf("expected TLS interception reload rejection, got %v", err)
	}
	if p.effectiveConfig().TLSInterception.Enabled {
		t.Fatal("rejected TLS interception reload changed active config")
	}
}

func TestPhase16IPv6AndMalformedConnectInputsBlocked(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.SSRF.AllowPrivateIPs = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, sc, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, target := range []string{
		"http://[fe80::1]/latest/meta-data/",
		"http://[::ffff:127.0.0.1]/admin",
		"http://[fd00:ec2::254]/latest/meta-data/",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("IPv6 SSRF target %q status=%d, want 403 (%s)", target, rec.Code, rec.Body.String())
		}
	}

	bad := httptest.NewRequest(http.MethodConnect, "/", nil)
	bad.Host = ":443"
	recBad := httptest.NewRecorder()
	p.ServeHTTP(recBad, bad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("malformed CONNECT target status=%d, want 400", recBad.Code)
	}
}

func TestPhase16ProxyShutdownAndRestart(t *testing.T) {
	t.Parallel()
	newServer := func() (*Proxy, *httptest.Server) {
		p, _ := newProxyForTest(t, nil)
		return p, httptest.NewServer(p)
	}
	p1, srv1 := newServer()
	if p1 == nil || srv1 == nil {
		t.Fatal("first proxy failed to start")
	}
	addr := srv1.Listener.Addr().String()
	resp, err := http.Get(srv1.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz before shutdown: %v", err)
	}
	_ = resp.Body.Close()
	srv1.Close()
	if _, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		t.Fatal("expected proxy listener to refuse connections after shutdown")
	}

	_, srv2 := newServer()
	defer srv2.Close()
	resp2, err := http.Get(srv2.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz after restart: %v", err)
	}
	body, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"status":"ok"`)) {
		t.Fatalf("restart healthz status=%d body=%s", resp2.StatusCode, body)
	}
}
