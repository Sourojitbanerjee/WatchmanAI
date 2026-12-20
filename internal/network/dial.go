// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// DialError is a typed failure from PinnedDialer. Reason is a machine-readable
// category: dns_rebind, ssrf_metadata, ssrf_private, dns_timeout, dns_cancelled,
// dns_error, invalid_target, or connect_failed.
type DialError struct {
	Reason string
	Detail string
	Err    error
}

func (e *DialError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return e.Detail
	}
	return e.Reason
}

func (e *DialError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type controlBlockError struct {
	addr netip.Addr
	err  error
}

func (e *controlBlockError) Error() string {
	if e == nil || e.err == nil {
		return "socket control blocked destination"
	}
	return e.err.Error()
}

func (e *controlBlockError) Unwrap() error { return e.err }

// PinnedDialer resolves hostnames through a SecureResolver, validates every
// candidate address, then dials the validated IP literal directly while a
// socket Control hook re-verifies the exact peer IP before connect(2). The
// original hostname never reaches the OS resolver at dial time and remains the
// caller's TLS ServerName / HTTP Host.
type PinnedDialer struct {
	Resolver  *SecureResolver
	Timeout   time.Duration
	KeepAlive time.Duration
}

// NewPinnedDialer creates a PinnedDialer with secure defaults.
func NewPinnedDialer(resolver *SecureResolver) *PinnedDialer {
	if resolver == nil {
		resolver = NewResolver(ResolverConfig{})
	}
	return &PinnedDialer{
		Resolver:  resolver,
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
}

// DialContext implements net.Dialer.DialContext semantics with pinned,
// validated destinations. Retries happen only across addresses that were all
// validated for this dial; a security block is never retried.
func (d *PinnedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, &DialError{Reason: "invalid_target", Detail: "invalid dial target", Err: err}
	}
	portNum, perr := strconv.ParseUint(port, 10, 16)
	if perr != nil || portNum == 0 {
		return nil, &DialError{Reason: "invalid_target", Detail: "invalid destination port"}
	}
	resolver := d.Resolver
	if resolver == nil {
		resolver = NewResolver(ResolverConfig{})
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	var candidates []netip.Addr
	if literal, lerr := ParseAddr(host); lerr == nil {
		literal = literal.Unmap()
		if cerr := resolver.Policy().Check(literal); cerr != nil {
			return nil, dialBlockFromPolicy(host, cerr)
		}
		candidates = []netip.Addr{literal}
	} else {
		if isLegacyNumericHost(host) {
			return nil, &DialError{Reason: "invalid_target", Detail: fmt.Sprintf("non-canonical numeric host %q rejected", host)}
		}
		res, rerr := resolver.Resolve(ctx, host)
		if rerr != nil {
			return nil, dialBlockFromResolve(host, rerr)
		}
		candidates = res.Addrs
	}
	if len(candidates) == 0 {
		return nil, &DialError{Reason: "dns_error", Detail: fmt.Sprintf("no validated address available for %q", host)}
	}

	validated := make(map[netip.Addr]struct{}, len(candidates))
	for _, c := range candidates {
		validated[c.Unmap()] = struct{}{}
	}

	// Bound cumulative dial time across all candidate IPs so a blackholed host
	// with multiple addresses cannot multiply the per-dial timeout.
	dialCtx := ctx
	var dialCancel context.CancelFunc
	if timeout > 0 {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > timeout {
			dialCtx, dialCancel = context.WithTimeout(ctx, timeout)
			defer dialCancel()
		}
	}

	var lastErr error
	for _, candidate := range candidates {
		if dialCtx.Err() != nil {
			return nil, &DialError{Reason: "connect_failed", Detail: "dial context ended", Err: dialCtx.Err()}
		}
		candidate = candidate.Unmap()
		dialer := &net.Dialer{
			Timeout:   timeout,
			KeepAlive: d.KeepAlive,
			Control: func(_, controlAddr string, _ syscall.RawConn) error {
				cHost, _, splitErr := net.SplitHostPort(controlAddr)
				if splitErr != nil {
					return &controlBlockError{err: &DialError{Reason: "invalid_target", Detail: "malformed socket control address"}}
				}
				peer, parseErr := ParseAddr(cHost)
				if parseErr != nil {
					return &controlBlockError{err: &DialError{Reason: "invalid_target", Detail: "non-IP socket target rejected"}}
				}
				peer = peer.Unmap()
				if _, ok := validated[peer]; !ok || peer != candidate {
					return &controlBlockError{addr: peer, err: &DialError{Reason: "dns_rebind", Detail: "socket peer address does not match the validated dial address"}}
				}
				if cerr := resolver.Policy().Check(peer); cerr != nil {
					return &controlBlockError{addr: peer, err: dialBlockFromPolicy(host, cerr)}
				}
				return nil
			},
		}
		conn, dialErr := dialer.DialContext(dialCtx, network, net.JoinHostPort(candidate.String(), strconv.FormatUint(portNum, 10)))
		if dialErr == nil {
			return conn, nil
		}
		var controlErr *controlBlockError
		if errors.As(dialErr, &controlErr) {
			var de *DialError
			if errors.As(controlErr, &de) {
				return nil, de
			}
			return nil, &DialError{Reason: "ssrf_private", Detail: controlErr.Error(), Err: dialErr}
		}
		var direct *DialError
		if errors.As(dialErr, &direct) {
			return nil, direct
		}
		if dialCtx.Err() != nil {
			return nil, &DialError{Reason: "connect_failed", Detail: "dial context ended", Err: dialCtx.Err()}
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errors.New("no validated dial address")
	}
	return nil, &DialError{Reason: "connect_failed", Detail: "failed to connect to validated destination", Err: lastErr}
}

func dialBlockFromResolve(host string, err error) *DialError {
	var ne *Error
	if errors.As(err, &ne) {
		reason := "dns_error"
		switch ne.Kind {
		case ErrorTimeout:
			reason = "dns_timeout"
		case ErrorCancelled:
			reason = "dns_cancelled"
		case ErrorBlocked:
			reason = "ssrf_private"
			if ne.Class == ClassCloudMetadata {
				reason = "ssrf_metadata"
			}
		}
		return &DialError{Reason: reason, Detail: ne.Reason, Err: ne}
	}
	return &DialError{Reason: "dns_error", Detail: fmt.Sprintf("DNS resolution for %q failed", host), Err: err}
}

func dialBlockFromPolicy(host string, err error) *DialError {
	var be *BlockedError
	if errors.As(err, &be) {
		reason := "ssrf_private"
		if be.Class == ClassCloudMetadata {
			reason = "ssrf_metadata"
		}
		return &DialError{Reason: reason, Detail: fmt.Sprintf("dial to %q blocked: %s", host, be.Reason), Err: be}
	}
	return &DialError{Reason: "ssrf_private", Detail: fmt.Sprintf("dial to %q blocked", host), Err: err}
}

// isLegacyNumericHost reports whether host looks like a non-canonical numeric
// IPv4 spelling (hex, octal, integer, or 2/3-part shorthand) that some system
// resolvers interpret as an IP literal. Such hosts are rejected for hostnames.
func isLegacyNumericHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	parts := strings.Split(h, ".")
	if len(parts) > 4 {
		return false
	}
	hasDigit := false
	for _, part := range parts {
		if part == "" {
			return false
		}
		lower := strings.ToLower(part)
		if strings.HasPrefix(lower, "0x") {
			if len(lower) == 2 {
				return false
			}
			for _, c := range lower[2:] {
				if !strings.ContainsRune("0123456789abcdef", c) {
					return false
				}
			}
			hasDigit = true
			continue
		}
		for _, c := range lower {
			if c < '0' || c > '9' {
				return false
			}
		}
		hasDigit = true
	}
	return hasDigit
}
