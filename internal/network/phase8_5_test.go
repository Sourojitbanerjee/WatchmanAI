// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package network

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type slowCountingResolver struct {
	calls atomic.Int32
	delay time.Duration
	addrs []string
}

func (r *slowCountingResolver) LookupHost(ctx context.Context, _ string) ([]string, error) {
	r.calls.Add(1)
	select {
	case <-time.After(r.delay):
		return r.addrs, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestSecureResolverSingleflightCoalescesConcurrentLookups(t *testing.T) {
	up := &slowCountingResolver{
		delay: 40 * time.Millisecond,
		addrs: []string{"93.184.216.34"},
	}
	res := NewResolver(ResolverConfig{
		Resolver:        up,
		Timeout:         2 * time.Second,
		CacheTTL:        time.Minute,
		MaxCacheEntries: 64,
	})

	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := res.Resolve(context.Background(), "example.com")
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("Resolve failed: %v", err)
	}
	if got := up.calls.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce 20 lookups into 1 upstream call, got %d", got)
	}
}

func TestPinnedDialerCumulativeTimeoutAcrossCandidates(t *testing.T) {
	// Multiple unroutable/blackhole candidates must share the cumulative dial timeout
	// rather than multiplying timeout * len(candidates).
	up := &slowCountingResolver{
		delay: 0,
		addrs: []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"},
	}
	res := NewResolver(ResolverConfig{
		Resolver: up,
		Timeout:  time.Second,
	})
	d := &PinnedDialer{
		Resolver: res,
		Timeout:  120 * time.Millisecond,
	}
	start := time.Now()
	_, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("blackhole.example", "443"))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected dial error on blackhole addresses")
	}
	// If timeout were per-candidate (4 * 120ms = 480ms+), elapsed would exceed 350ms.
	// Allow generous CI slack while verifying cumulative bounding.
	if elapsed > 350*time.Millisecond {
		t.Fatalf("expected cumulative dial timeout ~120ms, took %v", elapsed)
	}
}
