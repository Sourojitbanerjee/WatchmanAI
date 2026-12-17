// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package network implements Watchman's centralized DNS and outbound network
// security boundary: authoritative special-purpose IP classification,
// controlled DNS resolution with bounded TTL-aware caching, and pinned dialing
// that binds validated addresses to the actual socket connection.
package network

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Class identifies the special-purpose or global-unicast category of an IP address.
type Class string

const (
	ClassPublic        Class = "public"
	ClassLoopback      Class = "loopback"
	ClassPrivate       Class = "private"
	ClassShared        Class = "shared_address"
	ClassLinkLocal     Class = "link_local"
	ClassUnspecified   Class = "unspecified"
	ClassMulticast     Class = "multicast"
	ClassBroadcast     Class = "broadcast"
	ClassDocumentation Class = "documentation"
	ClassBenchmarking  Class = "benchmarking"
	ClassReserved      Class = "reserved"
	ClassUniqueLocal   Class = "unique_local"
	ClassDiscard       Class = "discard_only"
	ClassTranslation   Class = "translation"
	ClassTransition    Class = "transition"
	ClassIETF          Class = "ietf_protocol"
	ClassCloudMetadata Class = "cloud_metadata"
	ClassZone          Class = "zone_identifier"
)

// Classification describes the security classification of one normalized address.
type Classification struct {
	Addr           netip.Addr
	Class          Class
	Description    string
	Internal       bool
	NonOverridable bool
	MappedIPv4     bool
	Zone           string
	EmbeddedIPv4   []netip.Addr
}

type classEntry struct {
	prefix         netip.Prefix
	class          Class
	internal       bool
	nonOverridable bool
	embeddedV4     bool
	description    string
}

func mustPrefix(cidr string) netip.Prefix {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		panic(fmt.Sprintf("network: invalid static CIDR %q: %v", cidr, err))
	}
	return p
}

// Tables follow the IANA IPv4 and IPv6 Special-Purpose Address Registries.
// More specific prefixes appear before broader covering prefixes.
var ipv4Classes = []classEntry{
	{mustPrefix("169.254.169.254/32"), ClassCloudMetadata, true, true, false, "cloud instance metadata (IMDS)"},
	{mustPrefix("168.63.129.16/32"), ClassCloudMetadata, true, true, false, "Azure WireServer metadata"},
	{mustPrefix("100.100.100.200/32"), ClassCloudMetadata, true, true, false, "Alibaba Cloud metadata"},
	{mustPrefix("255.255.255.255/32"), ClassBroadcast, true, true, false, "limited broadcast"},
	{mustPrefix("0.0.0.0/32"), ClassUnspecified, true, true, false, "IPv4 unspecified"},
	{mustPrefix("0.0.0.0/8"), ClassReserved, true, false, false, "this network (RFC 1122)"},
	{mustPrefix("10.0.0.0/8"), ClassPrivate, true, false, false, "RFC 1918 private"},
	{mustPrefix("100.64.0.0/10"), ClassShared, true, false, false, "shared address space / CGNAT (RFC 6598)"},
	{mustPrefix("127.0.0.0/8"), ClassLoopback, true, false, false, "IPv4 loopback"},
	{mustPrefix("169.254.0.0/16"), ClassLinkLocal, true, true, false, "IPv4 link-local"},
	{mustPrefix("172.16.0.0/12"), ClassPrivate, true, false, false, "RFC 1918 private"},
	{mustPrefix("192.0.0.0/24"), ClassIETF, true, false, false, "IETF protocol assignments"},
	{mustPrefix("192.0.2.0/24"), ClassDocumentation, true, false, false, "TEST-NET-1 documentation"},
	{mustPrefix("192.31.196.0/24"), ClassReserved, true, false, false, "AS112-v4"},
	{mustPrefix("192.52.193.0/24"), ClassReserved, true, false, false, "AMT"},
	{mustPrefix("192.88.99.0/24"), ClassReserved, true, false, false, "deprecated 6to4 relay anycast"},
	{mustPrefix("192.168.0.0/16"), ClassPrivate, true, false, false, "RFC 1918 private"},
	{mustPrefix("192.175.48.0/24"), ClassReserved, true, false, false, "direct delegation AS112"},
	{mustPrefix("198.18.0.0/15"), ClassBenchmarking, true, false, false, "network interconnect device benchmarking"},
	{mustPrefix("198.51.100.0/24"), ClassDocumentation, true, false, false, "TEST-NET-2 documentation"},
	{mustPrefix("203.0.113.0/24"), ClassDocumentation, true, false, false, "TEST-NET-3 documentation"},
	{mustPrefix("224.0.0.0/4"), ClassMulticast, true, true, false, "IPv4 multicast"},
	{mustPrefix("240.0.0.0/4"), ClassReserved, true, false, false, "IPv4 reserved"},
}

var ipv6Classes = []classEntry{
	{mustPrefix("fd00:ec2::254/128"), ClassCloudMetadata, true, true, false, "AWS IPv6 instance metadata"},
	{mustPrefix("::/128"), ClassUnspecified, true, true, false, "IPv6 unspecified"},
	{mustPrefix("::1/128"), ClassLoopback, true, false, false, "IPv6 loopback"},
	{mustPrefix("64:ff9b::/96"), ClassTranslation, false, false, true, "NAT64 well-known prefix"},
	{mustPrefix("::/96"), ClassReserved, true, false, true, "IPv4-compatible (deprecated)"},
	{mustPrefix("64:ff9b:1::/48"), ClassTranslation, true, false, false, "NAT64 local-use prefix"},
	{mustPrefix("100::/64"), ClassDiscard, true, false, false, "discard-only"},
	{mustPrefix("2001::/32"), ClassTransition, false, false, true, "Teredo"},
	{mustPrefix("2001:2::/48"), ClassBenchmarking, true, false, false, "benchmarking"},
	{mustPrefix("2001:3::/32"), ClassIETF, true, false, false, "AMT"},
	{mustPrefix("2001:4:112::/48"), ClassReserved, true, false, false, "AS112-v6"},
	{mustPrefix("2001:10::/28"), ClassReserved, true, false, false, "deprecated ORCHID"},
	{mustPrefix("2001:20::/28"), ClassIETF, true, false, false, "ORCHIDv2"},
	{mustPrefix("2001:db8::/32"), ClassDocumentation, true, false, false, "documentation"},
	{mustPrefix("2002::/16"), ClassTransition, false, false, true, "6to4"},
	{mustPrefix("2620:4f:8000::/48"), ClassReserved, true, false, false, "AS112-v6"},
	{mustPrefix("3fff::/20"), ClassDocumentation, true, false, false, "documentation (RFC 9637)"},
	{mustPrefix("5f00::/16"), ClassReserved, true, false, false, "SRv6 SID"},
	{mustPrefix("fc00::/7"), ClassUniqueLocal, true, false, false, "unique local address (RFC 4193)"},
	{mustPrefix("fec0::/10"), ClassReserved, true, false, false, "deprecated site-local"},
	{mustPrefix("fe80::/10"), ClassLinkLocal, true, true, false, "IPv6 link-local"},
	{mustPrefix("ff00::/8"), ClassMulticast, true, true, false, "IPv6 multicast"},
}

// ErrInvalidAddress reports a malformed IP address representation.
var ErrInvalidAddress = errors.New("network: invalid IP address")

// ParseAddr parses a strict standard IPv4 or IPv6 address, including IPv6 zone
// syntax. It rejects whitespace, brackets, and non-canonical legacy spellings;
// legacy inet_aton spellings are handled by internal/destination for URL hosts.
func ParseAddr(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, fmt.Errorf("%w: empty", ErrInvalidAddress)
	}
	if strings.ContainsAny(raw, " \t\r\n[]/") {
		return netip.Addr{}, fmt.Errorf("%w: %q", ErrInvalidAddress, raw)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %q", ErrInvalidAddress, raw)
	}
	return addr, nil
}

// FromNetIP converts a net.IP to a canonical netip.Addr, unmapping IPv4-in-IPv6.
func FromNetIP(ip net.IP) (netip.Addr, bool) {
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// Classify normalizes addr and returns its special-purpose classification.
// IPv6 zone identifiers, IPv4-mapped IPv6 addresses, and IPv4 addresses
// embedded in transition formats are all evaluated.
func Classify(addr netip.Addr) Classification {
	if !addr.IsValid() {
		return Classification{Class: ClassReserved, Internal: true, NonOverridable: true, Description: "invalid address"}
	}
	info := Classification{Addr: addr}
	if zone := addr.Zone(); zone != "" {
		info.Zone = zone
		info.Class = ClassZone
		info.Internal = true
		info.NonOverridable = true
		info.Description = "IPv6 zone identifier is not permitted for outbound destinations"
		info.Addr = addr.WithZone("")
		return info
	}
	if addr.Is4In6() {
		info.MappedIPv4 = true
		addr = addr.Unmap()
		info.Addr = addr
	}
	if addr.Is4() {
		return classifyIPv4(addr, info)
	}
	return classifyIPv6(addr, info)
}

func classifyIPv4(addr netip.Addr, info Classification) Classification {
	b := addr.As4()
	p := netip.PrefixFrom(netip.AddrFrom4(b), 32)
	for _, entry := range ipv4Classes {
		if entry.prefix.Contains(p.Addr()) {
			info.Class = entry.class
			info.Internal = entry.internal
			info.NonOverridable = entry.nonOverridable
			info.Description = entry.description
			return info
		}
	}
	info.Class = ClassPublic
	info.Description = "global unicast"
	return info
}

func classifyIPv6(addr netip.Addr, info Classification) Classification {
	addr = addr.WithZone("")
	info.Addr = addr
	var matched *classEntry
	for i := range ipv6Classes {
		if ipv6Classes[i].prefix.Contains(addr) {
			matched = &ipv6Classes[i]
			break
		}
	}
	switch {
	case matched != nil:
		info.Class = matched.class
		info.Internal = matched.internal
		info.NonOverridable = matched.nonOverridable
		info.Description = matched.description
		if matched.embeddedV4 {
			applyEmbeddedIPv4(&info, extractEmbeddedIPv4(addr, matched.prefix))
		}
	case addr.IsGlobalUnicast():
		info.Class = ClassPublic
		info.Description = "global unicast"
	default:
		info.Class = ClassReserved
		info.Internal = true
		info.Description = "non-global IPv6 address"
	}
	return info
}

func applyEmbeddedIPv4(info *Classification, embedded []netip.Addr) {
	info.EmbeddedIPv4 = append(info.EmbeddedIPv4, embedded...)
	for _, v4 := range embedded {
		sub := classifyIPv4(v4, Classification{Addr: v4})
		if sub.NonOverridable {
			info.NonOverridable = true
			info.Internal = true
			info.Class = sub.Class
			info.Description = fmt.Sprintf("%s carrying non-overridable IPv4 %s (%s)", info.Description, v4, sub.Description)
			return
		}
		if sub.Internal {
			info.Internal = true
			if info.Class == ClassPublic || info.Class == ClassTranslation || info.Class == ClassTransition {
				info.Class = sub.Class
				info.Description = fmt.Sprintf("%s carrying internal IPv4 %s (%s)", info.Description, v4, sub.Description)
			}
		}
	}
}

func extractEmbeddedIPv4(addr netip.Addr, prefix netip.Prefix) []netip.Addr {
	b := addr.As16()
	v4 := func(a, b2, c, d byte) netip.Addr {
		return netip.AddrFrom4([4]byte{a, b2, c, d})
	}
	zero := func(from, to int) bool {
		for i := from; i < to; i++ {
			if b[i] != 0 {
				return false
			}
		}
		return true
	}
	switch prefix.String() {
	case "64:ff9b::/96", "64:ff9b:1::/48":
		return []netip.Addr{v4(b[12], b[13], b[14], b[15])}
	case "2002::/16":
		return []netip.Addr{v4(b[2], b[3], b[4], b[5])}
	case "2001::/32":
		return []netip.Addr{
			v4(b[4], b[5], b[6], b[7]),
			v4(b[12]^0xff, b[13]^0xff, b[14]^0xff, b[15]^0xff),
		}
	}
	if zero(0, 12) && (b[12] != 0 || b[13] != 0 || b[14] != 0 || b[15] > 1) {
		return []netip.Addr{v4(b[12], b[13], b[14], b[15])}
	}
	return nil
}

// IsNonOverridable reports whether addr belongs to the immutable SSRF floor:
// cloud metadata, link-local, multicast, unspecified, broadcast, or a zone
// identifier. Neither allowlists nor trusted domains may waive this floor.
func IsNonOverridable(addr netip.Addr) bool {
	return Classify(addr).NonOverridable
}

// IsInternal reports whether addr is non-public or special-purpose and blocked
// by default (unless explicitly allowed by policy).
func IsInternal(addr netip.Addr) bool {
	return Classify(addr).Internal
}

// IsNonOverridableIP is the net.IP convenience form of IsNonOverridable.
func IsNonOverridableIP(ip net.IP) bool {
	addr, ok := FromNetIP(ip)
	if !ok {
		return ip == nil
	}
	return IsNonOverridable(addr)
}

// IsInternalIP is the net.IP convenience form of IsInternal.
func IsInternalIP(ip net.IP) bool {
	addr, ok := FromNetIP(ip)
	if !ok {
		return ip == nil
	}
	return IsInternal(addr)
}

// BlockedError reports a destination address rejected by AddressPolicy.
type BlockedError struct {
	Addr   netip.Addr
	Class  Class
	Reason string
}

func (e *BlockedError) Error() string {
	if e == nil {
		return ""
	}
	return e.Reason
}

// AddressPolicy configures destination address admission. Non-overridable
// addresses are always rejected before AllowPrivate or Allow are consulted.
type AddressPolicy struct {
	AllowPrivate bool
	Allow        func(netip.Addr) bool
	Deny         func(netip.Addr) bool
}

// DefaultAddressPolicy blocks all special-purpose/internal addresses.
func DefaultAddressPolicy() *AddressPolicy { return &AddressPolicy{} }

// Check validates addr against the policy.
func (p *AddressPolicy) Check(addr netip.Addr) error {
	if !addr.IsValid() {
		return &BlockedError{Class: ClassReserved, Reason: "invalid destination IP"}
	}
	c := Classify(addr)
	if c.NonOverridable {
		return &BlockedError{Addr: addr, Class: c.Class, Reason: fmt.Sprintf("address %s blocked: %s", addr, c.Description)}
	}
	if p != nil && p.Deny != nil && p.Deny(addr) {
		return &BlockedError{Addr: addr, Class: c.Class, Reason: fmt.Sprintf("address %s blocked by explicit deny policy", addr)}
	}
	if !c.Internal {
		return nil
	}
	if p != nil && p.AllowPrivate {
		return nil
	}
	if p != nil && p.Allow != nil && p.Allow(addr) {
		return nil
	}
	return &BlockedError{Addr: addr, Class: c.Class, Reason: fmt.Sprintf("address %s blocked: %s", addr, c.Description)}
}
