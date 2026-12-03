// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package destination

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
)

var (
	ErrEmptyHost      = errors.New("destination: empty host")
	ErrInvalidPort    = errors.New("destination: invalid port")
	ErrInvalidNetwork = errors.New("destination: invalid network")
	ErrInvalidHost    = errors.New("destination: invalid host")
)

func hasUnsafeHostChars(host string) bool {
	for _, r := range host {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// NormalizeHost canonicalizes a host token by trimming whitespace, dropping a
// single root dot, stripping any IPv6 zone identifier, and lowercasing.
func NormalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(host, ".")
	host = stripIPv6Zone(host)
	return strings.ToLower(host)
}

func hasEmptyDNSLabel(host string) bool {
	return strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..")
}

// NormalizeIP reduces IPv4-mapped IPv6 addresses to canonical 4-byte IPv4 form.
func NormalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

func stripIPv6Zone(host string) string {
	if idx := strings.Index(host, "%"); idx != -1 {
		return host[:idx]
	}
	return host
}

// ParsePort parses a strict 1..65535 TCP/UDP port number.
func ParsePort(port string) (uint16, error) {
	port = strings.TrimSpace(port)
	if port == "" {
		return 0, fmt.Errorf("%w: empty", ErrInvalidPort)
	}
	n, err := strconv.ParseUint(port, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q", ErrInvalidPort, port)
	}
	if n == 0 || n > 65535 {
		return 0, fmt.Errorf("%w: %d out of range 1-65535", ErrInvalidPort, n)
	}
	return uint16(n), nil
}

// New constructs a validated Destination from network, host, and port.
func New(network Network, host string, port uint16) (Destination, error) {
	if !network.Valid() {
		return Destination{}, fmt.Errorf("%w: %q", ErrInvalidNetwork, string(network))
	}
	if rejectMalformedZone(strings.TrimSpace(host)) {
		return Destination{}, fmt.Errorf("%w: zone separator on non-IPv6 host %q", ErrEmptyHost, host)
	}
	host = NormalizeHost(host)
	if host == "" {
		return Destination{}, ErrEmptyHost
	}
	if hasUnsafeHostChars(host) {
		return Destination{}, fmt.Errorf("%w: control or whitespace character in %q", ErrInvalidHost, host)
	}
	if hasEmptyDNSLabel(host) {
		return Destination{}, fmt.Errorf("%w: empty DNS label in %q", ErrInvalidHost, host)
	}
	if port == 0 {
		return Destination{}, fmt.Errorf("%w: 0", ErrInvalidPort)
	}
	if ip := ParseIPLiteral(host); ip != nil {
		host = ip.String()
	}
	return Destination{Network: network, Host: host, Port: port}, nil
}

func rejectMalformedZone(raw string) bool {
	idx := strings.Index(raw, "%")
	if idx == -1 {
		return false
	}
	return net.ParseIP(stripIPv6Zone(raw)) == nil
}

// ParseHostPort constructs a Destination from an authority "host:port" string.
func ParseHostPort(network Network, hostPort string) (Destination, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(hostPort))
	if err != nil {
		return Destination{}, fmt.Errorf("destination: parse %q: %w", hostPort, err)
	}
	parsedPort, err := ParsePort(port)
	if err != nil {
		return Destination{}, err
	}
	return New(network, host, parsedPort)
}
