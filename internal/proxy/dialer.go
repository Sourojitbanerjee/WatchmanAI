// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package proxy implements Watchman's network security boundary: Fetch proxy,
// Forward HTTP + CONNECT tunnel proxy, TLS MITM inspection, WebSocket proxy,
// and DNS-rebinding-safe pinned dialing built over Phase 2 scanner primitives.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// DialBlockError classifies a dial-time SSRF or DNS-rebinding block safely.
type DialBlockError struct {
	Reason blockreason.Reason
	Detail string
}

func (e *DialBlockError) Error() string {
	if e == nil {
		return ""
	}
	return e.Detail
}

type ctxKeyType int

const ctxKeyDialSnapshot ctxKeyType = iota + 1

// ContextWithDialSnapshot attaches a validated Phase 2 DialScanSnapshot to ctx.
func ContextWithDialSnapshot(ctx context.Context, snap scanner.DialScanSnapshot) context.Context {
	return context.WithValue(ctx, ctxKeyDialSnapshot, snap)
}

// SnapshotFromResult derives a DialScanSnapshot from an allowed scanner.Result
// and parsed URL port. Returns (_, false) when the URL resolved no verified IPs
// (e.g. IP literal or custom test mock without IPs, where literal IP checks still apply).
func SnapshotFromResult(rawURL string, res scanner.Result) (scanner.DialScanSnapshot, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return scanner.DialScanSnapshot{}, false
	}
	host := destination.NormalizeHost(u.Hostname())
	port := effectivePort(u)
	return scanner.NewDialScanSnapshot(host, port, res.SSRFResolvedIPs)
}

func effectivePort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := strings.TrimSpace(u.Port()); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	default:
		return ""
	}
}

// SafeDialContext creates a net.Dialer DialContext function backed by Watchman's
// Phase 2 ValidateDialTarget defense against DNS rebinding TOCTOU attacks.
//
// Security invariant & documented OS stack boundary (Phase 3 Req #15):
// POSIX connect(2) has no atomic connect-by-hostname-with-expected-IP syscall.
// SafeDialContext eliminates re-resolution TOCTOU by:
//  1. Extracting the pre-validated IP(s) from the scan-time DialScanSnapshot
//     (and fallback from ctx or explicit snapshot) and dialing the pinned IP
//     literal directly so no second DNS resolution occurs between scan and connect;
//  2. Installing a net.Dialer.Control hook that re-parses the exact socket peer
//     IP immediately before connect(2) and enforces sc.ValidateDialTarget
//     against non-overridable metadata, private CIDR, and snapshot IP:port bindings.
func SafeDialContext(sc *scanner.Scanner, timeout time.Duration, fixedSnap *scanner.DialScanSnapshot) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial target %q: %w", addr, err)
		}
		if _, perr := strconv.ParseUint(port, 10, 16); perr != nil || port == "0" {
			return nil, &DialBlockError{Reason: blockreason.BadRequest, Detail: "invalid destination port"}
		}

		var snap scanner.DialScanSnapshot
		hasSnap := false
		if fixedSnap != nil && fixedSnap.Host != "" {
			snap = *fixedSnap
			hasSnap = true
		} else if s, ok := ctx.Value(ctxKeyDialSnapshot).(scanner.DialScanSnapshot); ok && s.Host != "" {
			snap = s
			hasSnap = true
		}

		// Determine exact dial targets without triggering a fresh unpinned DNS lookup.
		candidates, derr := resolvePinnedDialAddresses(ctx, sc, snap, hasSnap, host, port)
		if derr != nil {
			return nil, derr
		}

		var lastErr error
		for _, targetAddr := range candidates {
			dialer := &net.Dialer{
				Timeout:   timeout,
				KeepAlive: 30 * time.Second,
				Control: func(_ string, controlAddr string, _ syscall.RawConn) error {
					cHost, cPort, splitErr := net.SplitHostPort(controlAddr)
					if splitErr != nil {
						return &DialBlockError{Reason: blockreason.BadRequest, Detail: "malformed socket control address"}
					}
					ip := destination.NormalizeIP(net.ParseIP(cHost))
					if ip == nil {
						return &DialBlockError{Reason: blockreason.BadRequest, Detail: "non-IP socket target rejected"}
					}
					if sc != nil {
						v := sc.ValidateDialTarget(snap, host, cPort, ip)
						switch v {
						case scanner.DialAllowed:
							return nil
						case scanner.DialBlockedMetadata:
							return &DialBlockError{Reason: blockreason.SSRFMetadata, Detail: "dial blocked: cloud metadata / non-overridable target"}
						case scanner.DialBlockedRebind:
							return &DialBlockError{Reason: blockreason.SSRFDNSRebind, Detail: "dial blocked: DNS rebind mismatch against scan snapshot"}
						default:
							return &DialBlockError{Reason: blockreason.SSRFPrivateIP, Detail: "dial blocked: private/internal IP target"}
						}
					}
					if destination.IsNonOverridableSSRFTarget(ip) {
						return &DialBlockError{Reason: blockreason.SSRFMetadata, Detail: "dial blocked: non-overridable target"}
					}
					return nil
				},
			}
			conn, dialErr := dialer.DialContext(ctx, network, targetAddr)
			if dialErr == nil {
				return conn, nil
			}
			var blockErr *DialBlockError
			if errors.As(dialErr, &blockErr) {
				return nil, dialErr // fail immediately without retry on security block
			}
			lastErr = dialErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("no permitted dial addresses available")
	}
}

func resolvePinnedDialAddresses(
	_ context.Context,
	sc *scanner.Scanner,
	snap scanner.DialScanSnapshot,
	hasSnap bool,
	host string,
	port string,
) ([]string, error) {
	// If literal IP already, validate directly and pin.
	if litIP := destination.ParseIPLiteral(host); litIP != nil {
		if sc != nil {
			switch sc.ValidateDialTarget(snap, host, port, litIP) {
			case scanner.DialBlockedMetadata:
				return nil, &DialBlockError{Reason: blockreason.SSRFMetadata, Detail: "metadata IP literal blocked"}
			case scanner.DialBlockedRebind:
				return nil, &DialBlockError{Reason: blockreason.SSRFDNSRebind, Detail: "IP literal mismatch against snapshot"}
			case scanner.DialBlockedPrivateIP:
				return nil, &DialBlockError{Reason: blockreason.SSRFPrivateIP, Detail: "private IP literal blocked"}
			case scanner.DialBlockedInvalid:
				return nil, &DialBlockError{Reason: blockreason.BadRequest, Detail: "invalid dial target IP"}
			}
		}
		return []string{net.JoinHostPort(litIP.String(), port)}, nil
	}

	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if hasSnap && snap.Host == normHost && len(snap.IPs) > 0 {
		if snap.Port != "" && port != "" && snap.Port != port {
			return nil, &DialBlockError{Reason: blockreason.SSRFDNSRebind, Detail: fmt.Sprintf("dial port %s mismatches scan snapshot port %s", port, snap.Port)}
		}
		addrs := make([]string, 0, len(snap.IPs))
		for ipStr := range snap.IPs {
			addrs = append(addrs, net.JoinHostPort(ipStr, port))
		}
		return addrs, nil
	}

	// No snapshot attached -> fail closed if SSRF checks enabled via Scanner;
	// resolve once and validate every returned IP through ValidateDialTarget.
	ips, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
	if err != nil || len(ips) == 0 {
		return nil, &DialBlockError{Reason: blockreason.SSRFPrivateIP, Detail: fmt.Sprintf("DNS lookup failed before dial for %q", host)}
	}
	var addrs []string
	for _, entry := range ips {
		ip := destination.NormalizeIP(entry.IP)
		if ip == nil {
			continue
		}
		if sc != nil {
			v := sc.ValidateDialTarget(scanner.DialScanSnapshot{}, host, port, ip)
			if v == scanner.DialBlockedMetadata {
				return nil, &DialBlockError{Reason: blockreason.SSRFMetadata, Detail: "resolved metadata IP blocked"}
			}
			if v != scanner.DialAllowed {
				return nil, &DialBlockError{Reason: blockreason.SSRFPrivateIP, Detail: "resolved private/internal IP blocked"}
			}
		} else if destination.IsNonOverridableSSRFTarget(ip) {
			return nil, &DialBlockError{Reason: blockreason.SSRFMetadata, Detail: "resolved metadata IP blocked"}
		}
		addrs = append(addrs, net.JoinHostPort(ip.String(), port))
	}
	if len(addrs) == 0 {
		return nil, &DialBlockError{Reason: blockreason.SSRFPrivateIP, Detail: "no routable IP resolved"}
	}
	return addrs, nil
}
