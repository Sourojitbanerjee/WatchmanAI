// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package network

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func BenchmarkClassifyIPv4(b *testing.B) {
	addr := netip.MustParseAddr("93.184.216.34")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Classify(addr)
	}
}

func BenchmarkClassifyEmbeddedIPv6(b *testing.B) {
	addr := netip.MustParseAddr("64:ff9b::10.0.0.5")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Classify(addr)
	}
}

func BenchmarkPolicyCheck(b *testing.B) {
	addr := netip.MustParseAddr("10.1.2.3")
	p := DefaultAddressPolicy()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = p.Check(addr)
	}
}

func BenchmarkResolveUncached(b *testing.B) {
	stub := &stubResolver{}
	stub.set("api.example", "93.184.216.34", "2606:4700:4700::1111")
	r := NewResolver(ResolverConfig{Resolver: stub, Timeout: time.Second})
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Resolve(ctx, "api.example"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkResolveCached(b *testing.B) {
	stub := &ttlStubResolver{ttl: time.Minute}
	stub.set("api.example", "93.184.216.34")
	r := NewResolver(ResolverConfig{Resolver: stub, MaxCacheEntries: 16})
	if _, err := r.Resolve(context.Background(), "api.example"); err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Resolve(ctx, "api.example"); err != nil {
			b.Fatal(err)
		}
	}
}
