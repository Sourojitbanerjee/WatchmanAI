// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package destination provides canonical target representation, alternate IP
// literal parsing, IPv4-in-IPv6 tunnel extraction, non-overridable SSRF floor
// classification, and IDNA domain matching.
package destination

import (
	"net"
	"strconv"
	"strings"
)

// Network names the transport over which a destination is reached.
type Network string

const (
	NetworkTCP Network = "tcp"
	NetworkUDP Network = "udp"
)

// String returns the canonical transport string.
func (n Network) String() string { return string(n) }

// Valid reports whether n is a recognized transport.
func (n Network) Valid() bool {
	switch n {
	case NetworkTCP, NetworkUDP:
		return true
	default:
		return false
	}
}

// Destination is a canonicalized, port-specific network target.
type Destination struct {
	Network Network
	Host    string
	Port    uint16
}

// IsLiteralIP reports whether Host parses as an IP literal in any supported spelling.
func (d Destination) IsLiteralIP() bool {
	return ParseIPLiteral(d.Host) != nil
}

// IP returns the canonical IP address if Host is a literal IP.
func (d Destination) IP() (net.IP, bool) {
	ip := ParseIPLiteral(d.Host)
	if ip == nil {
		return nil, false
	}
	return ip, true
}

// String renders Destination cleanly for diagnostics and audit records.
func (d Destination) String() string {
	host := d.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return string(d.Network) + "://" + host + ":" + strconv.FormatUint(uint64(d.Port), 10)
}

// Equal reports whether two Destinations refer to the exact same network, host, and port.
func (d Destination) Equal(other Destination) bool {
	return d.Network == other.Network && d.Host == other.Host && d.Port == other.Port
}

// Scope describes how broadly a destination rule applies.
type Scope int

const (
	ScopeNone Scope = iota
	ScopeExact
	ScopePortless
)

// String renders Scope for audit logs.
func (s Scope) String() string {
	switch s {
	case ScopeExact:
		return "exact"
	case ScopePortless:
		return "portless"
	default:
		return "none"
	}
}

// Effect represents the verdict produced by evaluating a rule.
type Effect int

const (
	EffectNoMatch Effect = iota
	EffectAllow
	EffectDeny
)

// String renders Effect for audit logs.
func (e Effect) String() string {
	switch e {
	case EffectAllow:
		return "allow"
	case EffectDeny:
		return "deny"
	default:
		return "no-match"
	}
}

// Source identifies which policy rule surface produced a Decision.
type Source int

const (
	SourceNone Source = iota
	SourceImmutableFloor
	SourceTrustedDomain
	SourceIPAllowlist
	SourceBlocklist
	SourceStrictAllowlist
	SourceGuardGrant
)

// String renders Source for audit logs.
func (s Source) String() string {
	switch s {
	case SourceImmutableFloor:
		return "immutable-floor"
	case SourceTrustedDomain:
		return "trusted-domain"
	case SourceIPAllowlist:
		return "ip-allowlist"
	case SourceBlocklist:
		return "blocklist"
	case SourceStrictAllowlist:
		return "strict-allowlist"
	case SourceGuardGrant:
		return "guard-grant"
	default:
		return "unknown"
	}
}

// Decision captures a destination evaluation verdict along with its policy provenance.
type Decision struct {
	Effect Effect
	Scope  Scope
	Source Source
	Rule   string
}

// Matched reports whether a rule produced a binding Allow or Deny effect.
func (d Decision) Matched() bool { return d.Effect != EffectNoMatch }
