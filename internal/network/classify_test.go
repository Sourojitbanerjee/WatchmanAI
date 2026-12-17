// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package network

import (
	"net"
	"net/netip"
	"testing"
)

func TestIPv4ClassificationBoundaries(t *testing.T) {
	t.Parallel()
	cases := []struct {
		addr           string
		class          Class
		internal       bool
		nonOverridable bool
	}{
		// Public boundaries adjacent to special-purpose ranges.
		{"1.1.1.1", ClassPublic, false, false},
		{"8.8.8.8", ClassPublic, false, false},
		{"9.255.255.255", ClassPublic, false, false},
		{"11.0.0.0", ClassPublic, false, false},
		{"100.63.255.255", ClassPublic, false, false},
		{"100.128.0.0", ClassPublic, false, false},
		{"172.15.255.255", ClassPublic, false, false},
		{"172.32.0.0", ClassPublic, false, false},
		{"192.167.255.255", ClassPublic, false, false},
		{"192.169.0.0", ClassPublic, false, false},
		{"198.17.255.255", ClassPublic, false, false},
		{"198.20.0.0", ClassPublic, false, false},
		{"223.255.255.255", ClassPublic, false, false},
		// Special-purpose IPv4.
		{"0.0.0.0", ClassUnspecified, true, true},
		{"0.1.2.3", ClassReserved, true, false},
		{"10.0.0.0", ClassPrivate, true, false},
		{"10.255.255.255", ClassPrivate, true, false},
		{"100.64.0.0", ClassShared, true, false},
		{"100.100.100.200", ClassCloudMetadata, true, true},
		{"100.127.255.255", ClassShared, true, false},
		{"127.0.0.1", ClassLoopback, true, false},
		{"127.255.255.255", ClassLoopback, true, false},
		{"168.63.129.16", ClassCloudMetadata, true, true},
		{"169.254.0.0", ClassLinkLocal, true, true},
		{"169.254.169.254", ClassCloudMetadata, true, true},
		{"169.254.255.255", ClassLinkLocal, true, true},
		{"172.16.0.0", ClassPrivate, true, false},
		{"172.31.255.255", ClassPrivate, true, false},
		{"192.0.0.1", ClassIETF, true, false},
		{"192.0.2.1", ClassDocumentation, true, false},
		{"192.88.99.1", ClassReserved, true, false},
		{"192.168.1.1", ClassPrivate, true, false},
		{"198.18.0.1", ClassBenchmarking, true, false},
		{"198.19.255.255", ClassBenchmarking, true, false},
		{"198.51.100.1", ClassDocumentation, true, false},
		{"203.0.113.1", ClassDocumentation, true, false},
		{"224.0.0.1", ClassMulticast, true, true},
		{"239.255.255.255", ClassMulticast, true, true},
		{"240.0.0.1", ClassReserved, true, false},
		{"255.255.255.254", ClassReserved, true, false},
		{"255.255.255.255", ClassBroadcast, true, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.addr, func(t *testing.T) {
			t.Parallel()
			addr := netip.MustParseAddr(tc.addr)
			got := Classify(addr)
			if got.Class != tc.class || got.Internal != tc.internal || got.NonOverridable != tc.nonOverridable {
				t.Fatalf("Classify(%s) = {class=%s internal=%v nonOverridable=%v desc=%q}, want {class=%s internal=%v nonOverridable=%v}",
					tc.addr, got.Class, got.Internal, got.NonOverridable, got.Description, tc.class, tc.internal, tc.nonOverridable)
			}
		})
	}
}

func TestIPv6ClassificationAndEmbeddedIPv4(t *testing.T) {
	t.Parallel()
	cases := []struct {
		addr           string
		class          Class
		internal       bool
		nonOverridable bool
	}{
		{"::", ClassUnspecified, true, true},
		{"::1", ClassLoopback, true, false},
		{"::ffff:127.0.0.1", ClassLoopback, true, false},
		{"::ffff:169.254.169.254", ClassCloudMetadata, true, true},
		{"::ffff:8.8.8.8", ClassPublic, false, false},
		{"::169.254.169.254", ClassCloudMetadata, true, true},
		{"64:ff9b::169.254.169.254", ClassCloudMetadata, true, true},
		{"64:ff9b::10.0.0.5", ClassPrivate, true, false},
		{"64:ff9b::8.8.8.8", ClassTranslation, false, false},
		{"64:ff9b:1::1", ClassTranslation, true, false},
		{"100::1", ClassDiscard, true, false},
		{"2001:2::1", ClassBenchmarking, true, false},
		{"2001:db8::1", ClassDocumentation, true, false},
		{"3fff::1", ClassDocumentation, true, false},
		{"2002:a9fe:a9fe::1", ClassCloudMetadata, true, true},
		{"2002:0808:0808::1", ClassTransition, false, false},
		{"2001::0102:0304:0:0:5601:5601", ClassCloudMetadata, true, true},
		{"fc00::1", ClassUniqueLocal, true, false},
		{"fd00:ec2::254", ClassCloudMetadata, true, true},
		{"fd12:3456::1", ClassUniqueLocal, true, false},
		{"fe80::1", ClassLinkLocal, true, true},
		{"febf::1", ClassLinkLocal, true, true},
		{"fec0::1", ClassReserved, true, false},
		{"ff02::1", ClassMulticast, true, true},
		{"2606:4700:4700::1111", ClassPublic, false, false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.addr, func(t *testing.T) {
			t.Parallel()
			addr := netip.MustParseAddr(tc.addr)
			got := Classify(addr)
			if got.Class != tc.class || got.Internal != tc.internal || got.NonOverridable != tc.nonOverridable {
				t.Fatalf("Classify(%s) = {class=%s internal=%v nonOverridable=%v desc=%q}, want {class=%s internal=%v nonOverridable=%v}",
					tc.addr, got.Class, got.Internal, got.NonOverridable, got.Description, tc.class, tc.internal, tc.nonOverridable)
			}
		})
	}
}

func TestZoneIdentifierAndMalformedAddresses(t *testing.T) {
	t.Parallel()
	withZone, err := ParseAddr("fe80::1%eth0")
	if err != nil {
		t.Fatalf("ParseAddr zone: %v", err)
	}
	got := Classify(withZone)
	if got.Class != ClassZone || !got.NonOverridable || !got.Internal {
		t.Fatalf("zone identifier must be non-overridable zone class, got %+v", got)
	}
	if got.Zone != "eth0" {
		t.Fatalf("Zone = %q, want eth0", got.Zone)
	}
	for _, bad := range []string{"", " ", "127.0.0.1:80", "[::1]", "127.0.0.1/32", "not-an-ip", "0x7f000001", "2130706433"} {
		if _, err := ParseAddr(bad); err == nil {
			t.Fatalf("ParseAddr(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestAddressPolicyNeverWaivesFloor(t *testing.T) {
	t.Parallel()
	p := &AddressPolicy{
		AllowPrivate: true,
		Allow:        func(netip.Addr) bool { return true },
	}
	for _, raw := range []string{"169.254.169.254", "168.63.129.16", "100.100.100.200", "fd00:ec2::254", "255.255.255.255", "fe80::1", "ff02::1", "0.0.0.0", "64:ff9b::169.254.169.254", "2002:a9fe:a9fe::1"} {
		if err := p.Check(netip.MustParseAddr(raw)); err == nil {
			t.Fatalf("policy waived non-overridable address %s", raw)
		}
	}
	// Internal but not floor addresses can be explicitly allowed.
	if err := p.Check(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("AllowPrivate must permit loopback: %v", err)
	}
	def := DefaultAddressPolicy()
	if err := def.Check(netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("default policy must block loopback")
	}
	if err := def.Check(netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Fatal("default policy must block private")
	}
	if err := def.Check(netip.MustParseAddr("2606:4700:4700::1111")); err != nil {
		t.Fatalf("default policy blocked public IPv6: %v", err)
	}
}

func TestNetIPHelpersNormalizeMappedAddresses(t *testing.T) {
	t.Parallel()
	if !IsNonOverridableIP(net.ParseIP("::ffff:169.254.169.254")) {
		t.Fatal("IPv4-mapped metadata must be non-overridable")
	}
	if !IsInternalIP(net.ParseIP("::ffff:10.0.0.1")) {
		t.Fatal("IPv4-mapped private address must be internal")
	}
	if !IsInternalIP(nil) {
		t.Fatal("nil IP must be treated as internal/blocked")
	}
	if IsInternalIP(net.ParseIP("93.184.216.34")) {
		t.Fatal("public address reported internal")
	}
}
