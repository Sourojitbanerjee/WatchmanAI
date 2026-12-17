// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package destination

import (
	"net"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/network"
)

var metadataIPv4s = map[string]struct{}{
	"169.254.169.254": {}, // AWS / GCP / Azure / DigitalOcean IMDS
	"168.63.129.16":   {}, // Azure WireServer
	"100.100.100.200": {}, // Alibaba Cloud ECS metadata
}

var metadataIPv6 = map[string]struct{}{
	"fd00:ec2::254": {}, // AWS IPv6 IMDS
}

// IsCloudMetadataIP reports whether ip (or an embedded IPv4 form of ip) is a
// recognized cloud instance-metadata endpoint.
func IsCloudMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, form := range SSRFForms(ip) {
		if cloudMetadataEndpoint(form) {
			return true
		}
	}
	return false
}

func cloudMetadataEndpoint(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		_, ok := metadataIPv4s[v4.String()]
		return ok
	}
	_, ok := metadataIPv6[ip.String()]
	return ok
}

// IsNonOverridableSSRFTarget reports whether ip belongs to a non-overridable SSRF
// class (cloud metadata, link-local, multicast, or unspecified) that neither
// ssrf.ip_allowlist nor trusted_domains may ever waive.
func IsNonOverridableSSRFTarget(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if network.IsNonOverridableIP(ip) {
		return true
	}
	for _, form := range SSRFForms(ip) {
		if cloudMetadataEndpoint(form) ||
			form.IsLinkLocalUnicast() ||
			form.IsLinkLocalMulticast() ||
			form.IsInterfaceLocalMulticast() ||
			form.IsMulticast() ||
			form.IsUnspecified() {
			return true
		}
	}
	return false
}
