// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
)

// Resolver abstracts DNS resolution for SSRF scanning and dial-time rebind checks.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// StaticOverrideResolver serves configured hostname-to-IP overrides before
// delegating unresolved names to an upstream Resolver.
type StaticOverrideResolver struct {
	overrides map[string][]string
	upstream  Resolver
}

// NewStaticOverrideResolver builds an override-aware DNS Resolver defaulting to
// net.DefaultResolver when upstream is nil.
func NewStaticOverrideResolver(overrides map[string][]string, upstream Resolver) *StaticOverrideResolver {
	if upstream == nil {
		upstream = net.DefaultResolver
	}
	norm := make(map[string][]string, len(overrides))
	for host, ips := range overrides {
		key := normalizeHostKey(host)
		if key == "" || net.ParseIP(key) != nil {
			continue
		}
		cp := make([]string, len(ips))
		copy(cp, ips)
		norm[key] = cp
	}
	return &StaticOverrideResolver{overrides: norm, upstream: upstream}
}

// LookupHost returns configured override IPs for non-IP hostnames or delegates upstream.
func (r *StaticOverrideResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	key := normalizeHostKey(host)
	if net.ParseIP(key) != nil {
		return r.upstream.LookupHost(ctx, host)
	}
	if ips, ok := r.overrides[key]; ok {
		out := make([]string, len(ips))
		copy(out, ips)
		return out, nil
	}
	return r.upstream.LookupHost(ctx, host)
}

func normalizeHostKey(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

const maxConcurrentDNSLookups = 64

// LookupHost resolves host through the scanner's controlled resolver with the
// configured timeout and answer-count bound, failing closed on oversized
// answers. Dial-time fallback paths use this instead of an uncontrolled
// system resolver call.
func (s *Scanner) LookupHost(ctx context.Context, host string) ([]string, error) {
	if s == nil {
		return (net.DefaultResolver).LookupHost(ctx, host)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lookupCtx, cancel := context.WithTimeout(ctx, s.dnsTimeout)
	defer cancel()
	if s.dnsSem != nil {
		select {
		case s.dnsSem <- struct{}{}:
			defer func() { <-s.dnsSem }()
		case <-lookupCtx.Done():
			return nil, lookupCtx.Err()
		}
	}
	ips, err := s.resolver.LookupHost(lookupCtx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("DNS resolution for %q returned no addresses", host)
	}
	if s.dnsMaxIPs > 0 && len(ips) > s.dnsMaxIPs {
		return nil, fmt.Errorf("DNS resolution for %q returned %d addresses, above the limit of %d", host, len(ips), s.dnsMaxIPs)
	}
	out := make([]string, len(ips))
	copy(out, ips)
	return out, nil
}

// DialScanSnapshot captures the validated host, port, and IP set resolved during
// URL scanning so later dial hooks in Phase 3+ can detect TOCTOU DNS rebinding.
type DialScanSnapshot struct {
	Host string
	Port string
	IPs  map[string]struct{}
}

// DialVerdict classifies a dial-time address check against scan snapshot and SSRF rules.
type DialVerdict uint8

const (
	DialAllowed DialVerdict = iota
	DialBlockedRebind
	DialBlockedMetadata
	DialBlockedPrivateIP
	DialBlockedInvalid
)

// NewDialScanSnapshot records a validated resolved IP snapshot for an allowed URL scan.
func NewDialScanSnapshot(host, port string, resolvedIPs []string) (DialScanSnapshot, bool) {
	normHost := normalizeHostKey(host)
	if normHost == "" || len(resolvedIPs) == 0 {
		return DialScanSnapshot{}, false
	}
	ips := make(map[string]struct{}, len(resolvedIPs))
	for _, raw := range resolvedIPs {
		trimmed := strings.TrimSpace(raw)
		if idx := strings.IndexByte(trimmed, '%'); idx != -1 {
			trimmed = trimmed[:idx]
		}
		ip := destination.NormalizeIP(net.ParseIP(trimmed))
		if ip == nil {
			continue
		}
		ips[ip.String()] = struct{}{}
	}
	if len(ips) == 0 {
		return DialScanSnapshot{}, false
	}
	return DialScanSnapshot{
		Host: normHost,
		Port: strings.TrimSpace(port),
		IPs:  ips,
	}, true
}

// ValidateDialTarget verifies at dial time that dialIP is a permitted non-internal
// address AND matches the host:port scan snapshot to defend against DNS rebinding.
// Note: Because POSIX sockets do not provide a cross-platform atomic connect-by-name
// primitive pinned to a pre-validated IP natively in net.Dialer without custom
// Control/IP dialing, Phase 3 proxy dialers MUST dial the pinned snapshot IP directly
// (while preserving TLS ServerName/Host header) and re-check non-overridable floor
// ranges on the connected peer address inside Control.
func (s *Scanner) ValidateDialTarget(snapshot DialScanSnapshot, dialHost, dialPort string, dialIP net.IP) DialVerdict {
	if dialIP == nil {
		return DialBlockedInvalid
	}
	norm := destination.NormalizeIP(dialIP)
	if destination.IsNonOverridableSSRFTarget(norm) {
		if destination.IsCloudMetadataIP(norm) {
			return DialBlockedMetadata
		}
		return DialBlockedPrivateIP
	}
	if snapshot.Host != "" && normalizeHostKey(dialHost) == snapshot.Host {
		if snapshot.Port != "" && dialPort != "" && snapshot.Port != dialPort {
			return DialBlockedRebind
		}
		if _, seenAtScan := snapshot.IPs[norm.String()]; !seenAtScan {
			return DialBlockedRebind
		}
	}
	if s != nil && !s.IsTrustedDomain(dialHost) && s.IsInternalIP(norm) && !s.IsIPAllowlisted(norm) {
		return DialBlockedPrivateIP
	}
	return DialAllowed
}
