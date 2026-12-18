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
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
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

// validateRedirectURL enforces redirect scheme, userinfo, and HTTPS-to-HTTP
// downgrade rules before a redirect target is scanned or dialed.
func validateRedirectURL(next, previous *url.URL) error {
	if next == nil {
		return errors.New("redirect blocked: missing destination URL")
	}
	scheme := strings.ToLower(next.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("redirect blocked: scheme %q is not allowed", next.Scheme)
	}
	if next.User != nil {
		return errors.New("redirect blocked: userinfo in redirect destination is not allowed")
	}
	if previous != nil && strings.EqualFold(previous.Scheme, "https") && scheme == "http" {
		return errors.New("redirect blocked: HTTPS to HTTP downgrade is not allowed")
	}
	return nil
}

// validateRedirectDestination enforces redirect scheme, userinfo, downgrade,
// and cross-origin credential rules before any redirect hop is scanned or dialed.
func validateRedirectDestination(nextReq *http.Request, via []*http.Request) error {
	if nextReq == nil || nextReq.URL == nil {
		return errors.New("redirect blocked: missing destination URL")
	}
	var previous *url.URL
	if len(via) > 0 && via[len(via)-1] != nil {
		previous = via[len(via)-1].URL
	}
	if err := validateRedirectURL(nextReq.URL, previous); err != nil {
		return err
	}
	// Never forward credentials across origins; also drop proxy credentials
	// and cookies on redirect to a different host/port/scheme.
	if len(via) > 0 && via[0] != nil && via[0].URL != nil && !sameRedirectOrigin(via[0].URL, nextReq.URL) {
		for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
			nextReq.Header.Del(h)
		}
	}
	return nil
}

func sameRedirectOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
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

// DialSnapshotHolder safely shares the current hop's validated DNS snapshot
// between redirect evaluation and the dialer. It is needed because Go's
// http.Client builds redirect requests from the original request context and
// does not preserve context mutations made inside CheckRedirect.
type DialSnapshotHolder struct {
	mu   sync.RWMutex
	snap *scanner.DialScanSnapshot
}

// NewDialSnapshotHolder stores a copy of snap (or nil for no snapshot).
func NewDialSnapshotHolder(snap *scanner.DialScanSnapshot) *DialSnapshotHolder {
	h := &DialSnapshotHolder{}
	h.Set(snap)
	return h
}

// Set replaces the current snapshot. The value is copied defensively.
func (h *DialSnapshotHolder) Set(snap *scanner.DialScanSnapshot) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if snap == nil {
		h.snap = nil
		return
	}
	cp := *snap
	cp.IPs = make(map[string]struct{}, len(snap.IPs))
	for k := range snap.IPs {
		cp.IPs[k] = struct{}{}
	}
	h.snap = &cp
}

// Get returns a copy of the current snapshot, or nil.
func (h *DialSnapshotHolder) Get() *scanner.DialScanSnapshot {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.snap == nil {
		return nil
	}
	cp := *h.snap
	cp.IPs = make(map[string]struct{}, len(h.snap.IPs))
	for k := range h.snap.IPs {
		cp.IPs[k] = struct{}{}
	}
	return &cp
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
	return SafeDialContextWithHolder(sc, timeout, fixedSnap, nil)
}

// SafeDialContextWithHolder is SafeDialContext for callers that follow
// redirects: when holder is non-nil, the holder's current snapshot takes
// precedence over fixedSnap so each redirected hop uses its own scan-time pins.
func SafeDialContextWithHolder(sc *scanner.Scanner, timeout time.Duration, fixedSnap *scanner.DialScanSnapshot, holder *DialSnapshotHolder) func(ctx context.Context, network, addr string) (net.Conn, error) {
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
		var effectiveFixed *scanner.DialScanSnapshot
		if holder != nil {
			effectiveFixed = holder.Get()
		} else {
			effectiveFixed = fixedSnap
		}
		if effectiveFixed != nil && effectiveFixed.Host != "" {
			snap = *effectiveFixed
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

		validatedCandidates := make(map[string]struct{}, len(candidates))
		for _, c := range candidates {
			validatedCandidates[c] = struct{}{}
		}
		var lastErr error
		for _, targetAddr := range candidates {
			expectedAddr := targetAddr
			dialer := &net.Dialer{
				Timeout:   timeout,
				KeepAlive: 30 * time.Second,
				Control: func(_ string, controlAddr string, _ syscall.RawConn) error {
					cHost, cPort, splitErr := net.SplitHostPort(controlAddr)
					if splitErr != nil {
						return &DialBlockError{Reason: blockreason.BadRequest, Detail: "malformed socket control address"}
					}
					if _, ok := validatedCandidates[controlAddr]; !ok || controlAddr != expectedAddr {
						return &DialBlockError{Reason: blockreason.SSRFDNSRebind, Detail: "dial blocked: socket peer mismatch against validated candidates"}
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
	ctx context.Context,
	sc *scanner.Scanner,
	snap scanner.DialScanSnapshot,
	hasSnap bool,
	host string,
	port string,
) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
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
		seen := make(map[string]struct{}, len(snap.IPs))
		for ipStr := range snap.IPs {
			seen[ipStr] = struct{}{}
		}
		for ipStr := range seen {
			addrs = append(addrs, net.JoinHostPort(ipStr, port))
		}
		sort.Strings(addrs)
		return addrs, nil
	}

	// No snapshot attached -> fail closed: resolve through the scanner's
	// controlled resolver (timeout + answer-count bound) with the request
	// context, then validate every returned IP before dialing any candidate.
	var ips []string
	var err error
	if sc != nil {
		ips, err = sc.LookupHost(ctx, host)
	} else {
		var cancel context.CancelFunc
		lookupCtx := ctx
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			lookupCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		ips, err = net.DefaultResolver.LookupHost(lookupCtx, host)
		if cancel != nil {
			cancel()
		}
	}
	if err != nil || len(ips) == 0 {
		return nil, &DialBlockError{Reason: blockreason.SSRFPrivateIP, Detail: fmt.Sprintf("DNS lookup failed before dial for %q", host)}
	}
	addrs := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := destination.NormalizeIP(net.ParseIP(strings.TrimSpace(raw)))
		if ip == nil {
			return nil, &DialBlockError{Reason: blockreason.BadRequest, Detail: "malformed resolved address before dial"}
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
