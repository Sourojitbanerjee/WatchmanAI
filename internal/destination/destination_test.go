// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package destination

import (
	"net"
	"testing"
)

func TestAlternateIPAndEmbeddedIPv6Floor(t *testing.T) {
	t.Parallel()

	loopbacks := []string{
		"127.0.0.1",
		"0x7f000001",
		"2130706433",
		"0177.0.0.1",
		"127.1",
		"127.0.1",
		"::ffff:127.0.0.1",
		"::1",
		"fe80::1%eth0",
	}
	for _, h := range loopbacks {
		ip := ParseIPLiteral(h)
		if ip == nil {
			t.Fatalf("ParseIPLiteral(%q) = nil", h)
		}
	}

	metadataLiterals := []string{
		"169.254.169.254",
		"0xa9fea9fe",
		"2852039166",
		"0251.0376.0251.0376",
		"169.16689662",
		"::ffff:169.254.169.254",
		"64:ff9b::169.254.169.254",      // NAT64
		"2002:a9fe:a9fe::1",             // 6to4
		"2001::a9fe:a9fe:0:0:0:1",       // Teredo server = 169.254.169.254
		"2001::0102:0304:0:0:5601:5601", // Teredo XOR client -> 169.254.169.254
		"::169.254.169.254",             // IPv4-compat
		"168.63.129.16",
		"100.100.100.200",
		"fd00:ec2::254",
	}
	for _, raw := range metadataLiterals {
		ip := ParseIPLiteral(raw)
		if ip == nil {
			t.Fatalf("ParseIPLiteral(%q) = nil", raw)
		}
		if !IsCloudMetadataIP(ip) {
			t.Fatalf("IsCloudMetadataIP(%q -> %v) = false, want true", raw, ip)
		}
		if !IsNonOverridableSSRFTarget(ip) {
			t.Fatalf("IsNonOverridableSSRFTarget(%q -> %v) = false, want true", raw, ip)
		}
	}

	if ip := ParseIPLiteral("example.com"); ip != nil {
		t.Fatalf("ParseIPLiteral(example.com) = %v, want nil", ip)
	}
}

func TestNewParseResolvedAndMatchDomain(t *testing.T) {
	t.Parallel()

	d, err := New(NetworkTCP, "0x7f000001.", 8080)
	if err != nil {
		t.Fatalf("New valid alt IP error: %v", err)
	}
	if !d.IsLiteralIP() || d.Host != "127.0.0.1" {
		t.Fatalf("unexpected Destination: %+v", d)
	}

	for _, bad := range []string{"", ".example.com", "evil.com..", "bad\nhost", "evil%zone.com"} {
		if _, err := New(NetworkTCP, bad, 443); err == nil {
			t.Fatalf("New(%q) unexpectedly succeeded", bad)
		}
	}
	if _, err := New(NetworkTCP, "example.com", 0); err == nil {
		t.Fatal("port 0 must fail")
	}

	addrs := ParseResolved([]string{"8.8.8.8", "169.254.169.254", "fe80::1%en0"})
	floorHit, ok := FirstFloorHit(addrs)
	if !ok || floorHit.Display != "169.254.169.254" {
		t.Fatalf("FirstFloorHit = (%+v, %v)", floorHit, ok)
	}

	_, rfc1918, _ := net.ParseCIDR("10.0.0.0/8")
	hit, ok := FirstInternalHit(ParseResolved([]string{"64:ff9b::10.0.0.5"}), []*net.IPNet{rfc1918}, nil)
	if !ok || hit.Display != "64:ff9b::10.0.0.5" {
		t.Fatalf("FirstInternalHit NAT64 = (%+v, %v)", hit, ok)
	}

	if !AllUnspecified(ParseResolved([]string{"0.0.0.0", "::"})) {
		t.Fatal("AllUnspecified should be true")
	}
	if AllUnspecified(ParseResolved([]string{"0.0.0.0", "1.1.1.1"})) {
		t.Fatal("AllUnspecified should be false")
	}

	// Wildcard matching must not expand IP literals.
	if MatchDomain("192.168.1.1", "*.168.1.1") {
		t.Fatal("MatchDomain expanded wildcard onto IP literal")
	}
	if !MatchDomain("API.OpenAI.com.", "*.openai.com") {
		t.Fatal("MatchDomain failed wildcard case-insensitive root-dot check")
	}
	// IDNA Punycode / Unicode alignment
	if !MatchDomain("xn--bcher-kva.example", "bücher.example") {
		t.Fatal("MatchDomain IDNA match failed")
	}
}

func FuzzDestinationParsingAndDomain(f *testing.F) {
	f.Add("127.0.0.1", "api.example.com", "*.example.com")
	f.Add("0x7f000001", "xn--bcher-kva.example", "bücher.example")
	f.Add("64:ff9b::169.254.169.254", "192.168.1.1", "*.168.1.1")
	f.Fuzz(func(t *testing.T, host, d1, d2 string) {
		ip := ParseIPLiteral(host)
		if ip != nil {
			_ = IsNonOverridableSSRFTarget(ip)
			_ = IsCloudMetadataIP(ip)
		}
		_, _ = New(NetworkTCP, host, 443)
		_ = MatchDomain(d1, d2)
	})
}
