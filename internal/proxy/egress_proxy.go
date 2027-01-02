// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/network"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

const maxEgressProxyResponseBytes = 16 * 1024

// EgressProxyError reports a strict parent-proxy failure. Callers must fail
// closed and never retry directly to the origin destination.
type EgressProxyError struct {
	Detail string
	Err    error
}

func (e *EgressProxyError) Error() string {
	if e == nil {
		return "egress proxy error"
	}
	if e.Detail != "" {
		return e.Detail
	}
	return "egress proxy failed"
}

func (e *EgressProxyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ParseEgressProxy parses an explicit operator-configured parent proxy URL.
// Ambient environment proxy variables (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY) are
// intentionally never consulted.
func ParseEgressProxy(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, &EgressProxyError{Detail: "invalid egress_proxy URL", Err: err}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, &EgressProxyError{Detail: fmt.Sprintf("unsupported egress_proxy scheme %q", u.Scheme)}
	}
	if u.User != nil {
		return nil, &EgressProxyError{Detail: "embedded credentials in egress_proxy URL are not allowed"}
	}
	if u.Hostname() == "" {
		return nil, &EgressProxyError{Detail: "egress_proxy host is required"}
	}
	if u.Port() == "" {
		if scheme == "https" {
			u.Host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			u.Host = net.JoinHostPort(u.Hostname(), "80")
		}
	} else if n, err := strconv.Atoi(u.Port()); err != nil || n <= 0 || n > 65535 {
		return nil, &EgressProxyError{Detail: "egress_proxy port is invalid"}
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, &EgressProxyError{Detail: "egress_proxy URL must not contain path, query, or fragment"}
	}
	return u, nil
}

// dialEgressProxySocket connects to the configured parent proxy host while
// always blocking cloud metadata, link-local, multicast, unspecified, and zone
// targets. Private/loopback parent proxies are permitted only when
// allowPrivate is true.
func dialEgressProxySocket(
	ctx context.Context,
	sc *scanner.Scanner,
	proxyURL *url.URL,
	allowPrivate bool,
	timeout time.Duration,
	upstreamCAs *x509.CertPool,
) (net.Conn, error) {
	if proxyURL == nil {
		return nil, &EgressProxyError{Detail: "egress_proxy is not configured"}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	host := proxyURL.Hostname()
	port := proxyURL.Port()
	if port == "" {
		if strings.EqualFold(proxyURL.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}

	candidates, err := resolveEgressProxyCandidates(ctx, sc, host, port, allowPrivate)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, targetAddr := range candidates {
		expectedAddr := targetAddr
		dialer := &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
			Control: func(_, controlAddr string, _ syscall.RawConn) error {
				if controlAddr != expectedAddr {
					return &DialBlockError{Reason: blockreason.SSRFDNSRebind, Detail: "egress proxy socket address mismatch"}
				}
				cHost, _, splitErr := net.SplitHostPort(controlAddr)
				if splitErr != nil {
					return &DialBlockError{Reason: blockreason.BadRequest, Detail: "malformed egress proxy socket address"}
				}
				ip := destination.NormalizeIP(net.ParseIP(cHost))
				if ip == nil {
					return &DialBlockError{Reason: blockreason.BadRequest, Detail: "non-IP egress proxy socket target"}
				}
				return checkEgressProxyIP(ip, allowPrivate)
			},
		}
		rawConn, derr := dialer.DialContext(ctx, "tcp", targetAddr)
		if derr != nil {
			var blockErr *DialBlockError
			if errors.As(derr, &blockErr) {
				return nil, &EgressProxyError{Detail: "egress_proxy blocked: " + blockErr.Detail, Err: blockErr}
			}
			lastErr = derr
			continue
		}
		if strings.EqualFold(proxyURL.Scheme, "https") {
			tlsCfg := &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: host,
				RootCAs:    upstreamCAs,
			}
			tlsConn := tls.Client(rawConn, tlsCfg)
			hsCtx, cancel := context.WithTimeout(ctx, timeout)
			herr := tlsConn.HandshakeContext(hsCtx)
			cancel()
			if herr != nil {
				_ = rawConn.Close()
				return nil, &EgressProxyError{Detail: "egress_proxy TLS handshake failed", Err: herr}
			}
			return tlsConn, nil
		}
		return rawConn, nil
	}
	return nil, &EgressProxyError{Detail: "unable to reach configured egress_proxy", Err: lastErr}
}

func resolveEgressProxyCandidates(ctx context.Context, sc *scanner.Scanner, host, port string, allowPrivate bool) ([]string, error) {
	if lit := destination.ParseIPLiteral(host); lit != nil {
		if err := checkEgressProxyIP(lit, allowPrivate); err != nil {
			return nil, &EgressProxyError{Detail: "egress_proxy blocked: " + err.Error(), Err: err}
		}
		return []string{net.JoinHostPort(lit.String(), port)}, nil
	}
	var ips []string
	var err error
	if sc != nil {
		ips, err = sc.LookupHost(ctx, host)
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err = net.DefaultResolver.LookupHost(lookupCtx, host)
	}
	if err != nil || len(ips) == 0 {
		return nil, &EgressProxyError{Detail: "egress_proxy DNS resolution failed", Err: err}
	}
	out := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := destination.NormalizeIP(net.ParseIP(strings.TrimSpace(raw)))
		if ip == nil {
			return nil, &EgressProxyError{Detail: "malformed egress_proxy resolved IP"}
		}
		if berr := checkEgressProxyIP(ip, allowPrivate); berr != nil {
			return nil, &EgressProxyError{Detail: "egress_proxy blocked: " + berr.Error(), Err: berr}
		}
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	return out, nil
}

func checkEgressProxyIP(ip net.IP, allowPrivate bool) error {
	if destination.IsNonOverridableSSRFTarget(ip) || network.IsNonOverridableIP(ip) {
		return &DialBlockError{Reason: blockreason.SSRFMetadata, Detail: "cloud metadata or link-local egress_proxy target forbidden"}
	}
	if !allowPrivate && network.IsInternalIP(ip) {
		return &DialBlockError{Reason: blockreason.SSRFPrivateIP, Detail: "private/internal egress_proxy requires forward_proxy.egress_proxy_allow_private: true"}
	}
	return nil
}

// dialViaEgressProxy establishes an HTTP CONNECT tunnel to targetAddr through
// the configured parent proxy with zero direct fallback.
func dialViaEgressProxy(
	ctx context.Context,
	sc *scanner.Scanner,
	cfg config.ForwardProxy,
	targetAddr string,
	timeout time.Duration,
	upstreamCAs *x509.CertPool,
) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	proxyURL, err := ParseEgressProxy(cfg.EgressProxy)
	if err != nil || proxyURL == nil {
		if err != nil {
			return nil, err
		}
		return nil, &EgressProxyError{Detail: "egress_proxy not configured"}
	}
	tHost, tPort, serr := net.SplitHostPort(targetAddr)
	if serr != nil || tHost == "" || tPort == "" {
		return nil, &EgressProxyError{Detail: "invalid CONNECT tunnel target"}
	}
	if strings.ContainsAny(targetAddr, "\r\n\t ") {
		return nil, &EgressProxyError{Detail: "malformed characters in CONNECT target"}
	}

	conn, err := dialEgressProxySocket(ctx, sc, proxyURL, cfg.EgressProxyAllowPrivate, timeout, upstreamCAs)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	reqTarget := net.JoinHostPort(tHost, tPort)
	req := "CONNECT " + reqTarget + " HTTP/1.1\r\nHost: " + reqTarget + "\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, &EgressProxyError{Detail: "failed writing CONNECT request to egress_proxy", Err: err}
	}

	br := bufio.NewReaderSize(conn, maxEgressProxyResponseBytes)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, &EgressProxyError{Detail: "invalid CONNECT response from egress_proxy", Err: err}
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, &EgressProxyError{Detail: fmt.Sprintf("egress_proxy rejected CONNECT with HTTP %d", resp.StatusCode)}
	}
	if br.Buffered() > 0 {
		return &prefixedConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

type prefixedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}
