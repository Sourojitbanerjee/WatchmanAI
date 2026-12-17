// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package network

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func FuzzHostnameValidation(f *testing.F) {
	for _, seed := range []string{"example.com", "example.com.", "ÜBER.example", "fe80::1%eth0", "a..b", "", "127.0.0.1", "xn--bcher-kva.example"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, host string) {
		got, err := ValidateHostname(host)
		if err == nil && len(got) > defaultMaxHostLength {
			t.Fatalf("accepted overlong hostname: %d", len(got))
		}
		_, _ = ParseAddr(host)
	})
}

func FuzzIPClassification(f *testing.F) {
	for _, seed := range []string{"127.0.0.1", "::1", "::ffff:169.254.169.254", "64:ff9b::10.0.0.1", "2002:a9fe:a9fe::1", "255.255.255.255", "fe80::1%eth0", "not-an-ip", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		addr, err := ParseAddr(raw)
		if err != nil {
			return
		}
		c := Classify(addr)
		// Invariant: non-overridable is always internal.
		if c.NonOverridable && !c.Internal {
			t.Fatalf("non-overridable address not internal: %+v", c)
		}
		// Invariant: zone identifiers are always non-overridable.
		if addr.Zone() != "" && !c.NonOverridable {
			t.Fatalf("zone address not non-overridable: %+v", c)
		}
		if err := DefaultAddressPolicy().Check(addr); err == nil && c.NonOverridable {
			t.Fatalf("default policy allowed non-overridable address %s", addr)
		}
	})
}

func FuzzDNSAnswerProcessing(f *testing.F) {
	f.Add("93.184.216.34", "2606:4700:4700::1111", false)
	f.Add("127.0.0.1", "not-an-ip", false)
	f.Add("169.254.169.254", "", true)
	f.Fuzz(func(t *testing.T, a, b string, allowPrivate bool) {
		if len(a) > 256 || len(b) > 256 {
			return
		}
		stub := &stubResolver{}
		stub.set("fuzz.example", a, b)
		r := NewResolver(ResolverConfig{
			Resolver: stub,
			MaxAddrs: 4,
			Timeout:  50 * time.Millisecond,
			Policy:   &AddressPolicy{AllowPrivate: allowPrivate},
			CacheTTL: 0,
		})
		res, err := r.Resolve(context.Background(), "fuzz.example")
		if err != nil {
			return
		}
		for _, addr := range res.Addrs {
			if err := (&AddressPolicy{AllowPrivate: allowPrivate}).Check(addr); err != nil {
				t.Fatalf("resolver returned address rejected by same policy: %s", addr)
			}
		}
	})
}

func FuzzPolicyEvaluation(f *testing.F) {
	for _, seed := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "8.8.8.8", "::ffff:127.0.0.1", "fe80::1%eth0", "255.255.255.255"} {
		f.Add(seed, false)
	}
	f.Fuzz(func(t *testing.T, raw string, allowPrivate bool) {
		addr, err := ParseAddr(raw)
		if err != nil {
			return
		}
		p := &AddressPolicy{AllowPrivate: allowPrivate, Allow: func(netip.Addr) bool { return true }}
		err = p.Check(addr)
		if Classify(addr).NonOverridable && err == nil {
			t.Fatalf("non-overridable address %s allowed", addr)
		}
	})
}
