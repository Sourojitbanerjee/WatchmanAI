// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"net"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestResolvedSpecialPurposeIPv4AndIPv6BlockedConsistently(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	resolver := stubResolver{results: map[string][]string{
		"doc-v6.example":    {"2001:db8::1"},
		"bench-v4.example":  {"198.18.0.1"},
		"mixed.example":     {"93.184.216.34", "2001:db8::2"},
		"mapped.example":    {"::ffff:169.254.169.254"},
		"public-v6.example": {"2606:4700:4700::1111"},
	}}
	sc, err := NewWithOptions(cfg, Options{Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	for _, tc := range []struct {
		url     string
		blocked bool
		scanner string
	}{
		{"https://doc-v6.example/", true, ScannerSSRF},
		{"https://bench-v4.example/", true, ScannerSSRF},
		{"https://mixed.example/", true, ScannerSSRF},
		{"https://mapped.example/", true, ScannerSSRFMetadata},
		{"https://public-v6.example/", false, ""},
	} {
		res := sc.Scan(t.Context(), tc.url)
		if res.Allowed == tc.blocked {
			t.Fatalf("%s: Allowed=%v, want blocked=%v (result=%+v)", tc.url, res.Allowed, tc.blocked, res)
		}
		if tc.blocked && res.Scanner != tc.scanner {
			t.Fatalf("%s: scanner=%q, want %q", tc.url, res.Scanner, tc.scanner)
		}
	}
}

func TestResolverRebindingSimulationBlocked(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	results := map[string][]string{"rebind.example": {"93.184.216.34"}}
	sc, err := NewWithOptions(cfg, Options{Resolver: stubResolver{results: results}})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	res := sc.Scan(t.Context(), "https://rebind.example/")
	if !res.Allowed {
		t.Fatalf("clean first resolution rejected: %+v", res)
	}
	snap, ok := NewDialScanSnapshot("rebind.example", "443", res.SSRFResolvedIPs)
	if !ok {
		t.Fatal("missing dial snapshot")
	}

	// Simulate a DNS answer change after the scan authorized the destination.
	results["rebind.example"] = []string{"127.0.0.1"}
	if v := sc.ValidateDialTarget(snap, "rebind.example", "443", net.ParseIP("127.0.0.1")); v != DialBlockedRebind {
		t.Fatalf("rebound loopback address verdict=%v, want DialBlockedRebind", v)
	}
	results["rebind.example"] = []string{"169.254.169.254"}
	if v := sc.ValidateDialTarget(snap, "rebind.example", "443", net.ParseIP("169.254.169.254")); v != DialBlockedMetadata {
		t.Fatalf("rebound metadata address verdict=%v, want DialBlockedMetadata", v)
	}
}
