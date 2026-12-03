// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package destination

import (
	"net"
	"strings"
)

// ResolvedAddr pairs a canonicalized IP address with the verbatim spelling
// returned by the resolver.
type ResolvedAddr struct {
	IP      net.IP
	Display string
}

// ParseResolved parses and canonicalizes resolver IP strings once for uniform
// floor and internal CIDR validation.
func ParseResolved(ips []string) []ResolvedAddr {
	out := make([]ResolvedAddr, 0, len(ips))
	for _, raw := range ips {
		display := raw
		literal := raw
		if idx := strings.Index(literal, "%"); idx != -1 {
			literal = literal[:idx]
		}
		ip := net.ParseIP(literal)
		if ip == nil {
			continue
		}
		out = append(out, ResolvedAddr{IP: NormalizeIP(ip), Display: display})
	}
	return out
}

// FirstFloorHit returns the first resolved address matching the non-overridable SSRF floor.
func FirstFloorHit(addrs []ResolvedAddr) (ResolvedAddr, bool) {
	for _, a := range addrs {
		if IsNonOverridableSSRFTarget(a.IP) {
			return a, true
		}
	}
	return ResolvedAddr{}, false
}

// FirstInternalHit returns the first resolved address inside cidrs not waived by allowlisted.
func FirstInternalHit(addrs []ResolvedAddr, cidrs []*net.IPNet, allowlisted func(net.IP) bool) (ResolvedAddr, bool) {
	for _, a := range addrs {
		for _, cidr := range cidrs {
			if cidr == nil || !ContainsAnySSRFForm(cidr, a.IP) {
				continue
			}
			if allowlisted != nil && allowlisted(a.IP) {
				continue
			}
			return a, true
		}
	}
	return ResolvedAddr{}, false
}

// AllUnspecified reports whether addrs is non-empty and contains only unspecified addresses (0.0.0.0 or ::).
func AllUnspecified(addrs []ResolvedAddr) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if a.IP == nil || !a.IP.IsUnspecified() {
			return false
		}
	}
	return true
}
