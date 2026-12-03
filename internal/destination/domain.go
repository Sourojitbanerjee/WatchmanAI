// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package destination

import (
	"net"
	"strings"

	"golang.org/x/net/idna"
)

var hostIDNAProfile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.CheckHyphens(false),
)

// LookupASCII converts host to its IDNA A-label representation under the shared lookup profile.
func LookupASCII(host string) (string, error) {
	return hostIDNAProfile.ToASCII(host)
}

func canonicalDomainForMatch(value string) string {
	prefix := ""
	base := value
	if strings.HasPrefix(value, "*.") {
		prefix = "*."
		base = value[2:]
	}
	if base == "" || isDomainASCIIIdentity(base) {
		return value
	}
	ascii, err := LookupASCII(base)
	if err != nil || ascii == "" {
		return value
	}
	return prefix + ascii
}

func isDomainASCIIIdentity(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == 'x' && strings.HasPrefix(value[i:], "xn--") {
			return false
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

// MatchDomain reports whether hostname matches an exact or leading-wildcard pattern.
// IP literals match only exact equality and never match wildcards.
func MatchDomain(hostname, pattern string) bool {
	if hostname == pattern {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		host := strings.TrimSuffix(hostname, ".")
		suffix := strings.TrimSuffix(pattern[1:], ".")
		if len(suffix) > 1 && strings.HasSuffix(host, suffix) && isDomainASCIIIdentity(hostname) && net.ParseIP(host) == nil {
			return true
		}
	}
	hostname = strings.ToLower(strings.TrimSuffix(canonicalDomainForMatch(hostname), "."))
	pattern = strings.ToLower(strings.TrimSuffix(canonicalDomainForMatch(pattern), "."))
	if net.ParseIP(hostname) != nil {
		return hostname == pattern
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:]
		base := pattern[2:]
		return hostname == base || strings.HasSuffix(hostname, suffix)
	}
	return hostname == pattern
}

// MatchesDomainList reports whether hostname matches any pattern in patterns.
func MatchesDomainList(hostname string, patterns []string) bool {
	for _, pattern := range patterns {
		if MatchDomain(hostname, pattern) {
			return true
		}
	}
	return false
}
