// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package network

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubResolver struct {
	mu      sync.Mutex
	answers map[string][]string
	err     error
	delay   time.Duration
	calls   atomic.Int32
}

func (r *stubResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	r.calls.Add(1)
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	ips, ok := r.answers[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	out := make([]string, len(ips))
	copy(out, ips)
	return out, nil
}

func (r *stubResolver) set(host string, ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.answers == nil {
		r.answers = map[string][]string{}
	}
	r.answers[host] = ips
}

type ttlStubResolver struct {
	stubResolver
	ttl time.Duration
}

func (r *ttlStubResolver) LookupHostTTL(ctx context.Context, host string) ([]string, time.Duration, error) {
	ips, err := r.LookupHost(ctx, host)
	return ips, r.ttl, err
}

func TestResolveValidatesEveryAnswerAndMixedAnswersFailClosed(t *testing.T) {
	t.Parallel()
	stub := &stubResolver{}
	stub.set("public.example", "93.184.216.34", "2606:4700:4700::1111")
	stub.set("mixed.example", "93.184.216.34", "127.0.0.1")
	stub.set("private.example", "10.0.0.5")
	stub.set("metadata.example", "169.254.169.254")
	stub.set("mapped.example", "::ffff:127.0.0.1")
	stub.set("malformed.example", "93.184.216.34", "not-an-ip")
	stub.set("zone.example", "fe80::1%eth0")
	stub.set("empty.example", " ", "")
	r := NewResolver(ResolverConfig{Resolver: stub, Timeout: time.Second})

	res, err := r.Resolve(context.Background(), "public.example")
	if err != nil {
		t.Fatalf("public resolve failed: %v", err)
	}
	if len(res.Addrs) != 2 || res.Addrs[0].String() != "93.184.216.34" || res.Addrs[1].String() != "2606:4700:4700::1111" {
		t.Fatalf("unexpected addresses: %+v", res.Addrs)
	}

	blocked := map[string]Class{
		"mixed.example":     ClassLoopback,
		"private.example":   ClassPrivate,
		"metadata.example":  ClassCloudMetadata,
		"mapped.example":    ClassLoopback,
		"malformed.example": "",
		"zone.example":      "",
		"empty.example":     "",
	}
	for host, wantClass := range blocked {
		_, err := r.Resolve(context.Background(), host)
		if err == nil {
			t.Fatalf("resolve %s unexpectedly allowed", host)
		}
		var ne *Error
		if !errors.As(err, &ne) {
			t.Fatalf("resolve %s error is not *Error: %T %v", host, err, err)
		}
		if wantClass != "" {
			if ne.Kind != ErrorBlocked || ne.Class != wantClass {
				t.Fatalf("resolve %s = %+v, want blocked class %s", host, ne, wantClass)
			}
		}
	}
	if !strings.Contains(strings.ToLower(errString(r, "metadata.example")), "metadata") {
		t.Fatalf("metadata diagnostic should explain class without leaking internals: %s", errString(r, "metadata.example"))
	}
}

func errString(r *SecureResolver, host string) string {
	_, err := r.Resolve(context.Background(), host)
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestResolveAnswerCountBoundAndMalformedHandling(t *testing.T) {
	t.Parallel()
	stub := &stubResolver{}
	stub.set("many.example", "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4")
	r := NewResolver(ResolverConfig{Resolver: stub, MaxAddrs: 3, Timeout: time.Second})
	_, err := r.Resolve(context.Background(), "many.example")
	var ne *Error
	if !errors.As(err, &ne) || ne.Kind != ErrorTooMany {
		t.Fatalf("expected ErrorTooMany, got %v", err)
	}

	stub.set("bad.example", "1.1.1.1", "bad")
	_, err = r.Resolve(context.Background(), "bad.example")
	if !errors.As(err, &ne) || ne.Kind != ErrorMalformed {
		t.Fatalf("expected ErrorMalformed, got %v", err)
	}

	for _, host := range []string{"", "bad host", "../etc/passwd", "host%zone", ".leading", "a..b", "http://example.com"} {
		if _, err := r.Resolve(context.Background(), host); err == nil {
			t.Fatalf("invalid host %q accepted", host)
		}
	}
}

func TestResolveTimeoutCancellationAndNXDOMAIN(t *testing.T) {
	t.Parallel()
	slow := &stubResolver{delay: 200 * time.Millisecond}
	slow.set("slow.example", "1.1.1.1")
	r := NewResolver(ResolverConfig{Resolver: slow, Timeout: 20 * time.Millisecond})
	start := time.Now()
	_, err := r.Resolve(context.Background(), "slow.example")
	var ne *Error
	if !errors.As(err, &ne) || ne.Kind != ErrorTimeout {
		t.Fatalf("expected timeout, got %v", err)
	}
	if time.Since(start) > 1*time.Second {
		t.Fatalf("timeout not enforced promptly: %s", time.Since(start))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Resolve(ctx, "slow.example")
	if !errors.Is(err, context.Canceled) && !errors.As(err, &ne) {
		t.Fatalf("expected cancellation error, got %v", err)
	}

	nx := &stubResolver{err: &net.DNSError{Err: "no such host", Name: "missing.example", IsNotFound: true}}
	rn := NewResolver(ResolverConfig{Resolver: nx, Timeout: time.Second})
	_, err = rn.Resolve(context.Background(), "missing.example")
	if !errors.As(err, &ne) || ne.Kind != ErrorNXDomain {
		t.Fatalf("expected NXDOMAIN, got %v", err)
	}
}

func TestResolverCacheRespectsTTLAndBounds(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	ttlStub := &ttlStubResolver{ttl: 30 * time.Second}
	ttlStub.set("api.example", "93.184.216.34")
	r := NewResolver(ResolverConfig{
		Resolver:        ttlStub,
		MaxCacheEntries: 2,
		MaxCacheTTL:     time.Minute,
		Now:             func() time.Time { return now },
	})
	res, err := r.Resolve(context.Background(), "api.example")
	if err != nil {
		t.Fatalf("initial resolve: %v", err)
	}
	if res.Cached || res.TTL != 30*time.Second {
		t.Fatalf("unexpected initial resolution metadata: %+v", res)
	}
	ttlStub.set("api.example", "127.0.0.1")
	cached, err := r.Resolve(context.Background(), "api.example")
	if err != nil || !cached.Cached || cached.Addrs[0].String() != "93.184.216.34" {
		t.Fatalf("cache hit before TTL expiry failed: %+v err=%v", cached, err)
	}
	// Advance past TTL: stale value must not be served, and new private answer must be blocked.
	now = now.Add(31 * time.Second)
	if _, err := r.Resolve(context.Background(), "api.example"); err == nil {
		t.Fatal("expired cache entry was served or new blocked answer accepted")
	}
	if r.CacheLen() != 0 {
		t.Fatalf("expired entry retained: cache len=%d", r.CacheLen())
	}

	// Bound: only MaxCacheEntries entries retained, LRU eviction.
	ttlStub.set("a.example", "1.1.1.1")
	ttlStub.set("b.example", "1.0.0.1")
	ttlStub.set("c.example", "8.8.8.8")
	for _, h := range []string{"a.example", "b.example", "c.example"} {
		if _, err := r.Resolve(context.Background(), h); err != nil {
			t.Fatalf("resolve %s: %v", h, err)
		}
	}
	if r.CacheLen() > 2 {
		t.Fatalf("cache exceeded bound: %d", r.CacheLen())
	}
}

func TestResolveAllowsPrivateOnlyThroughExplicitPolicy(t *testing.T) {
	t.Parallel()
	stub := &stubResolver{}
	stub.set("internal.example", "10.1.2.3")
	def := NewResolver(ResolverConfig{Resolver: stub})
	if _, err := def.Resolve(context.Background(), "internal.example"); err == nil {
		t.Fatal("default policy allowed private address")
	}
	allowed := NewResolver(ResolverConfig{Resolver: stub, Policy: &AddressPolicy{AllowPrivate: true}})
	res, err := allowed.Resolve(context.Background(), "internal.example")
	if err != nil || len(res.Addrs) != 1 || res.Addrs[0] != netip.MustParseAddr("10.1.2.3") {
		t.Fatalf("explicit AllowPrivate failed: %+v err=%v", res, err)
	}
	// Explicit allowlist cannot permit a metadata address.
	stub.set("meta.example", "169.254.169.254")
	allowlisted := NewResolver(ResolverConfig{Resolver: stub, Policy: &AddressPolicy{Allow: func(netip.Addr) bool { return true }}})
	if _, err := allowlisted.Resolve(context.Background(), "meta.example"); err == nil {
		t.Fatal("allowlist waived metadata")
	}
}

func TestResolveLiteralAndConcurrency(t *testing.T) {
	t.Parallel()
	r := NewResolver(ResolverConfig{Resolver: &stubResolver{}})
	res, err := r.Resolve(context.Background(), "93.184.216.34")
	if err != nil || len(res.Addrs) != 1 {
		t.Fatalf("literal resolve failed: %+v err=%v", res, err)
	}
	if _, err := r.Resolve(context.Background(), "169.254.169.254"); err == nil {
		t.Fatal("metadata literal accepted")
	}

	stub := &stubResolver{}
	stub.set("public.example", "93.184.216.34")
	r = NewResolver(ResolverConfig{Resolver: stub, Timeout: time.Second})
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := r.Resolve(context.Background(), "public.example")
			if err != nil || len(res.Addrs) != 1 {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent resolve failed: %v", err)
		}
	}
}
