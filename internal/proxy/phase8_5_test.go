// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/certgen"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

func TestProxyHTTPSemaphoreSaturationFailsClosed(t *testing.T) {
	cfg := config.Defaults()
	cfg.RuntimeLimits.MaxConcurrentHTTPRequests = 2
	cfg.SSRF.AllowPrivateIPs = true
	sc, err := scanner.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	p, err := New(cfg, sc, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Hold both HTTP semaphore slots.
	p.httpSem <- struct{}{}
	p.httpSem <- struct{}{}
	defer func() {
		<-p.httpSem
		<-p.httpSem
	}()

	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/fetch?url=https://example.com", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests when httpSem is saturated, got %d (%s)", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("expected JSON error response, got %q: %v", rec.Body.String(), err)
	}
}

func TestProxyGzipSSEDecompressionBombBounded(t *testing.T) {
	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.SSRF.AllowPrivateIPs = true
	cfg.StreamingInspection.MaxTotalBytes = 4096
	cfg.StreamingInspection.MaxEventBytes = 1024
	sc, err := scanner.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	p, err := New(cfg, sc, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Build a gzipped SSE stream containing 200 KiB of SSE comments (": pad...")
	// that would bypass ev.Data-only accounting if not bounded before NewSSEReader.
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte("data: hello\n\n"))
	commentLine := ": " + strings.Repeat("x", 500) + "\n"
	for i := 0; i < 400; i++ {
		_, _ = gz.Write([]byte(commentLine))
	}
	_, _ = gz.Write([]byte("data: after-bomb\n\n"))
	_ = gz.Close()

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzBuf.Bytes())
	}))
	defer up.Close()

	req := httptest.NewRequest(http.MethodGet, up.URL, nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	body := rec.Body.String()
	if strings.Contains(body, "after-bomb") {
		t.Fatalf("expected gzipped SSE comment bomb to stop stream before after-bomb, got %q", body)
	}
}

func TestInterceptTLSTunnelDoesNotLeakGoroutinesOrSemSlots(t *testing.T) {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Watchman Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := certgen.NewCertCache(caCert, caKey, time.Hour, 64)
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.SSRF.AllowPrivateIPs = true
	sc, err := scanner.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	p, err := New(cfg, sc, nil, WithCertCache(cc))
	if err != nil {
		t.Fatal(err)
	}

	baseGoroutines := runtime.NumGoroutine()

	for i := 0; i < 5; i++ {
		clientConn, serverConn := net.Pipe()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.interceptTLSTunnel(context.Background(), serverConn, "example.com", "443", nil, "127.0.0.1", "", "", "")
		}()

		tlsConn := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true, ServerName: "example.com"})
		_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			_ = tlsConn.Close()
			t.Fatalf("client handshake %d: %v", i, err)
		}
		_, _ = io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
		_, _ = io.ReadAll(tlsConn)
		_ = tlsConn.Close()
		wg.Wait()
	}

	// Allow runtime scheduler to park/exit finished goroutines.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseGoroutines+2 {
		t.Fatalf("goroutine leak after interceptTLSTunnel: base=%d now=%d", baseGoroutines, got)
	}
}

func BenchmarkProxyHealthz(b *testing.B) {
	cfg := config.Defaults()
	sc, err := scanner.New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer sc.Close()
	p, err := New(cfg, sc, nil)
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/healthz", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
	}
}
