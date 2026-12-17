// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package remote implements Watchman's authenticated remote evidence delivery:
// endpoint validation, SSRF-guarded dialing, bounded persistent queues, retry
// with backoff, idempotency, and explicit delivery policies.
package remote

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/network"
)

const (
	defaultRequestTimeout = 10 * time.Second
	defaultMaxResponse    = int64(64 * 1024)
	maxRedirects          = 2
)

// EndpointConfig configures one remote evidence destination.
type EndpointConfig struct {
	URL                  string
	AllowInsecureHTTP    bool
	AllowPrivateNetworks bool
	Timeout              time.Duration
	MaxResponseBytes     int64
	// RootCAs adds a private CA bundle (for on-prem or test servers). TLS
	// certificate verification is always enforced; there is no skip option.
	RootCAs *x509.CertPool
}

// Endpoint is a validated remote destination bound to an SSRF-guarded client.
type Endpoint struct {
	url                  *url.URL
	client               *http.Client
	maxResponseBytes     int64
	allowPrivateNetworks bool
	resolver             *network.SecureResolver
}

// NewEndpoint validates cfg and builds a client that never disables TLS
// verification and re-checks every resolved address before dialing.
func NewEndpoint(cfg EndpointConfig) (*Endpoint, error) {
	raw := strings.TrimSpace(cfg.URL)
	if raw == "" {
		return nil, fmt.Errorf("%w: endpoint URL is required", sink.ErrUnsafeEndpoint)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", sink.ErrUnsafeEndpoint, err)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("%w: endpoint URL must not embed credentials", sink.ErrUnsafeEndpoint)
	}
	if parsed.Fragment != "" {
		return nil, fmt.Errorf("%w: endpoint URL must not contain a fragment", sink.ErrUnsafeEndpoint)
	}
	if parsed.Hostname() == "" {
		return nil, fmt.Errorf("%w: endpoint URL has no host", sink.ErrUnsafeEndpoint)
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !cfg.AllowInsecureHTTP {
			return nil, fmt.Errorf("%w: plain HTTP endpoint refused; use https or set allow_insecure_http explicitly", sink.ErrUnsafeEndpoint)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q", sink.ErrUnsafeEndpoint, parsed.Scheme)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	if timeout > 5*time.Minute {
		return nil, fmt.Errorf("%w: request timeout %s exceeds 5m", sink.ErrUnsafeEndpoint, timeout)
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxResponse
	}

	ep := &Endpoint{
		url:                  parsed,
		maxResponseBytes:     maxResp,
		allowPrivateNetworks: cfg.AllowPrivateNetworks,
	}
	ep.resolver = network.NewResolver(network.ResolverConfig{
		Resolver: net.DefaultResolver,
		Timeout:  timeout,
		MaxAddrs: 16,
		Policy:   &network.AddressPolicy{AllowPrivate: cfg.AllowPrivateNetworks},
	})

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    cfg.RootCAs,
	}
	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		DialContext:           ep.dialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	ep.client = &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("%w: too many redirects", sink.ErrUnsafeEndpoint)
			}
			if len(via) > 0 && req.Method != via[len(via)-1].Method {
				return fmt.Errorf("%w: redirect changed method from %s to %s", sink.ErrUnsafeEndpoint, via[len(via)-1].Method, req.Method)
			}
			if req.URL.Scheme != parsed.Scheme || !strings.EqualFold(req.URL.Host, parsed.Host) {
				return fmt.Errorf("%w: redirect to %q refused (cross-origin)", sink.ErrUnsafeEndpoint, req.URL.Host)
			}
			return nil
		},
	}
	return ep, nil
}

// URL returns the validated destination URL.
func (e *Endpoint) URL() *url.URL {
	if e == nil {
		return nil
	}
	clone := *e.url
	return &clone
}

// Client returns the guarded HTTP client.
func (e *Endpoint) Client() *http.Client {
	if e == nil {
		return nil
	}
	return e.client
}

// MaxResponseBytes returns the configured response body ceiling.
func (e *Endpoint) MaxResponseBytes() int64 {
	if e == nil {
		return defaultMaxResponse
	}
	return e.maxResponseBytes
}

// dialContext resolves the destination host once through the controlled,
// bounded resolver, validates every candidate address before dialing any, and
// dials the concrete validated IP so no second resolution occurs.
func (e *Endpoint) dialContext(ctx context.Context, networkName, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	res, rerr := e.resolver.Resolve(ctx, host)
	if rerr != nil {
		return nil, fmt.Errorf("%w: resolve evidence endpoint %q: %v", sink.ErrUnsafeEndpoint, host, rerr)
	}
	if len(res.Addrs) == 0 {
		return nil, fmt.Errorf("%w: no permitted address for %q", sink.ErrUnsafeEndpoint, host)
	}
	var lastErr error
	for _, candidate := range res.Addrs {
		if err := e.checkAddress(net.IP(candidate.AsSlice())); err != nil {
			return nil, err
		}
		dialer := &net.Dialer{Timeout: defaultRequestTimeout}
		conn, derr := dialer.DialContext(ctx, networkName, net.JoinHostPort(candidate.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%w: no permitted address for %q", sink.ErrUnsafeEndpoint, host)
	}
	return nil, lastErr
}

func (e *Endpoint) checkAddress(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("%w: empty address", sink.ErrUnsafeEndpoint)
	}
	addr, ok := network.FromNetIP(ip)
	if !ok {
		return fmt.Errorf("%w: invalid address", sink.ErrUnsafeEndpoint)
	}
	policy := &network.AddressPolicy{AllowPrivate: e.allowPrivateNetworks}
	if err := policy.Check(addr); err != nil {
		return fmt.Errorf("%w: %v", sink.ErrUnsafeEndpoint, err)
	}
	return nil
}
