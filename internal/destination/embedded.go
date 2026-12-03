// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package destination

import "net"

// EmbeddedIPv4 extracts IPv4 destinations carried inside fixed IPv6 transition/tunnel
// formats: NAT64 well-known 64:ff9b::/96, 6to4 2002::/16, Teredo 2001::/32 (both
// server and obfuscated client IPv4), and IPv4-compatible ::a.b.c.d (excluding :: and ::1).
func EmbeddedIPv4(ip net.IP) []net.IP {
	if ip == nil || ip.To4() != nil {
		return nil
	}
	b := ip.To16()
	if b == nil {
		return nil
	}
	v4 := func(a, b2, c, d byte) net.IP { return net.IPv4(a, b2, c, d).To4() }
	zero := func(from, to int) bool {
		for i := from; i < to; i++ {
			if b[i] != 0 {
				return false
			}
		}
		return true
	}
	switch {
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && zero(4, 12):
		return []net.IP{v4(b[12], b[13], b[14], b[15])}
	case b[0] == 0x20 && b[1] == 0x02:
		return []net.IP{v4(b[2], b[3], b[4], b[5])}
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00:
		return []net.IP{
			v4(b[4], b[5], b[6], b[7]),
			v4(b[12]^0xff, b[13]^0xff, b[14]^0xff, b[15]^0xff),
		}
	case zero(0, 12) && !zero(12, 15):
		return []net.IP{v4(b[12], b[13], b[14], b[15])}
	case zero(0, 12) && b[15] > 1:
		return []net.IP{v4(b[12], b[13], b[14], b[15])}
	}
	return nil
}

// SSRFForms returns NormalizeIP(ip) followed by all EmbeddedIPv4 interpretations.
func SSRFForms(ip net.IP) []net.IP {
	if ip == nil {
		return nil
	}
	return append([]net.IP{NormalizeIP(ip)}, EmbeddedIPv4(ip)...)
}

// ContainsAnySSRFForm reports whether cidr contains ip or any embedded IPv4 form.
func ContainsAnySSRFForm(cidr *net.IPNet, ip net.IP) bool {
	for _, form := range SSRFForms(ip) {
		if cidr.Contains(form) {
			return true
		}
	}
	return false
}
