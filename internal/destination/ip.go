// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package destination

import (
	"net"
	"strconv"
	"strings"
)

// ParseIPLiteral parses host as a standard IPv4/IPv6 address or an alternate
// inet_aton representation (hex, integer, octal, or 2-/3-part shorthand).
func ParseIPLiteral(host string) net.IP {
	host = strings.TrimSpace(host)
	host = stripIPv6Zone(host)
	host = strings.TrimSuffix(host, ".")
	ip := net.ParseIP(host)
	if ip == nil {
		ip = parseAlternativeIP(host)
	}
	return NormalizeIP(ip)
}

func parseAlternativeIP(host string) net.IP {
	if host == "" {
		return nil
	}
	if strings.Contains(host, ".") {
		return parseDottedInetAton(host)
	}
	value, ok := parseInetAtonComponent(host, 32)
	if !ok {
		return nil
	}
	return net.IPv4(byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
}

func parseDottedInetAton(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) < 2 || len(parts) > net.IPv4len {
		return nil
	}
	if len(parts) < net.IPv4len {
		widths := []int{8, 24}
		if len(parts) == 3 {
			widths = []int{8, 8, 16}
		}
		values := make([]uint64, len(parts))
		for i, part := range parts {
			value, ok := parseInetAtonComponent(part, widths[i])
			if !ok {
				return nil
			}
			values[i] = value
		}
		packed := values[0] << 24
		if len(values) == 2 {
			packed |= values[1]
		} else {
			packed |= values[1]<<16 | values[2]
		}
		return net.IPv4(byte(packed>>24), byte(packed>>16), byte(packed>>8), byte(packed))
	}
	octets := make([]byte, net.IPv4len)
	for i, part := range parts {
		val, ok := parseInetAtonComponent(part, 8)
		if !ok {
			return nil
		}
		octets[i] = byte(val & 0xFF)
	}
	for _, part := range parts {
		if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") ||
			(len(part) > 1 && part[0] == '0' && part != "0") {
			return net.IPv4(octets[0], octets[1], octets[2], octets[3])
		}
	}
	return nil
}

func parseInetAtonComponent(part string, bits int) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	switch {
	case strings.HasPrefix(part, "0x"), strings.HasPrefix(part, "0X"):
		base = 16
		digits = part[2:]
	case len(part) > 1 && part[0] == '0':
		base = 8
		digits = part[1:]
	}
	if digits == "" {
		return 0, false
	}
	value, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	if bits < 64 && value >= 1<<uint(bits) {
		return 0, false
	}
	return value, true
}
