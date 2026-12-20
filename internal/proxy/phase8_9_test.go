// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

func TestPhase89ConcurrentLoadLatencyPercentiles(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.ForwardProxy.Enabled = true
	cfg.TrustedDomains = []string{"load.fixture"}
	cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
	cfg.DNS.HostOverrides = map[string][]string{"load.fixture": {"127.0.0.1"}}
	cfg.FetchProxy.Monitoring.MaxReqPerMinute = 100000
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	p, err := New(cfg, sc, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(srvURL),
			MaxIdleConnsPerHost: 32,
		},
		Timeout: 5 * time.Second,
	}

	const workers = 16
	const reqsPerWorker = 25
	latencies := make([]time.Duration, 0, workers*reqsPerWorker)
	var latMu sync.Mutex
	var failures atomic.Int32
	var wg sync.WaitGroup

	target := "http://load.fixture:" + upURL.Port() + "/items"
	startAll := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < reqsPerWorker; i++ {
				t0 := time.Now()
				resp, rerr := client.Get(target)
				if rerr != nil {
					failures.Add(1)
					continue
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					failures.Add(1)
					continue
				}
				d := time.Since(t0)
				latMu.Lock()
				latencies = append(latencies, d)
				latMu.Unlock()
			}
		}()
	}
	wg.Wait()
	totalDur := time.Since(startAll)

	if f := failures.Load(); f != 0 {
		t.Fatalf("expected 0 failures under concurrent load, got %d", f)
	}
	slices.Sort(latencies)
	n := len(latencies)
	p50 := latencies[n*50/100]
	p95 := latencies[n*95/100]
	p99 := latencies[n*99/100]
	rps := float64(n) / totalDur.Seconds()
	t.Logf("Phase 8.9 load (%d reqs, %d workers): throughput=%.1f req/s p50=%v p95=%v p99=%v", n, workers, rps, p50, p95, p99)
}

func TestPhase89StressSecurityRemainsActiveUnderSaturationAndChurn(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.ForwardProxy.Enabled = true
	cfg.SSRF.AllowPrivateIPs = false
	cfg.RuntimeLimits.MaxConcurrentHTTPRequests = 8
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	p, err := New(cfg, sc, nil)
	if err != nil {
		t.Fatal(err)
	}

	baseGoroutines := runtime.NumGoroutine()
	var wg sync.WaitGroup
	var ssrfEscapes atomic.Int32
	var dlpEscapes atomic.Int32

	// Flood with concurrent cancellations, SSRF attempts, and DLP attempts.
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				if id%2 == 0 {
					req := httptest.NewRequest(http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil).WithContext(ctx)
					rec := httptest.NewRecorder()
					p.ServeHTTP(rec, req)
					if rec.Code != http.StatusForbidden && rec.Code != http.StatusTooManyRequests {
						ssrfEscapes.Add(1)
					}
				} else {
					key := "AKIA" + "IOSFODNN7EXAMPLE"
					req := httptest.NewRequest(http.MethodPost, up.URL, strings.NewReader(`{"k":"`+key+`"}`)).WithContext(ctx)
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					p.ServeHTTP(rec, req)
					if rec.Code != http.StatusForbidden && rec.Code != http.StatusTooManyRequests {
						dlpEscapes.Add(1)
					}
				}
				cancel()
			}
		}(g)
	}
	wg.Wait()

	if ssrfEscapes.Load() != 0 || dlpEscapes.Load() != 0 {
		t.Fatalf("security bypass under stress: ssrfEscapes=%d dlpEscapes=%d", ssrfEscapes.Load(), dlpEscapes.Load())
	}

	// Verify goroutines settle back down after churn.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after churn: base=%d now=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestPhase89ReliabilityRecoveryAfterUpstreamFailureAndStartStopCycles(t *testing.T) {
	var failUpstream atomic.Bool
	failUpstream.Store(true)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream.Load() {
			if hj, ok := w.(http.Hijacker); ok {
				c, _, err := hj.Hijack()
				if err == nil {
					_ = c.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"recovered":true}`))
	}))
	defer up.Close()

	for cycle := 0; cycle < 3; cycle++ {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		cfg.ForwardProxy.Enabled = true
		cfg.SSRF.AllowPrivateIPs = true
		cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
		sc := scanner.MustNew(cfg)
		p, err := New(cfg, sc, nil)
		if err != nil {
			sc.Close()
			t.Fatal(err)
		}

		// Upstream fails closed with 502 while broken.
		failUpstream.Store(true)
		reqFail := httptest.NewRequest(http.MethodGet, fmt.Sprintf("%s/c%d", up.URL, cycle), nil)
		recFail := httptest.NewRecorder()
		p.ServeHTTP(recFail, reqFail)
		if recFail.Code != http.StatusBadGateway {
			sc.Close()
			t.Fatalf("cycle %d: expected 502 on upstream failure, got %d", cycle, recFail.Code)
		}

		// Subsequent request succeeds immediately once upstream recovers.
		failUpstream.Store(false)
		reqOK := httptest.NewRequest(http.MethodGet, fmt.Sprintf("%s/c%d", up.URL, cycle), nil)
		recOK := httptest.NewRecorder()
		p.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			sc.Close()
			t.Fatalf("cycle %d: expected 200 after upstream recovery, got %d (%s)", cycle, recOK.Code, recOK.Body.String())
		}
		sc.Close()
	}
}
