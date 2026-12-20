// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package network

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultResolveTimeout = 5 * time.Second
	defaultMaxAddrs       = 16
	defaultMaxCacheTTL    = 5 * time.Minute
	defaultMaxHostLength  = 253
)

// HostResolver is the controlled DNS resolver abstraction. *net.Resolver and
// scanner test stubs satisfy it.
type HostResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// TTLResolver is optionally implemented by resolvers that report record TTLs.
// When a resolver does not report a TTL, resolution results are not cached
// unless the caller explicitly configures a CacheTTL.
type TTLResolver interface {
	LookupHostTTL(ctx context.Context, host string) ([]string, time.Duration, error)
}

// ErrorKind classifies controlled resolution failures.
type ErrorKind string

const (
	ErrorInvalidHost ErrorKind = "invalid_host"
	ErrorTimeout     ErrorKind = "timeout"
	ErrorCancelled   ErrorKind = "cancelled"
	ErrorNXDomain    ErrorKind = "nxdomain"
	ErrorLookup      ErrorKind = "lookup_error"
	ErrorEmpty       ErrorKind = "empty_answer"
	ErrorMalformed   ErrorKind = "malformed_answer"
	ErrorTooMany     ErrorKind = "too_many_answers"
	ErrorBlocked     ErrorKind = "address_blocked"
)

// Error is a structured, non-sensitive DNS resolution failure.
type Error struct {
	Kind   ErrorKind
	Host   string
	Reason string
	Class  Class
	Addr   netip.Addr
	Err    error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Reason != "" {
		return e.Reason
	}
	return fmt.Sprintf("DNS resolution for %q failed: %s", e.Host, e.Kind)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Resolution is the diagnostic result of a validated DNS lookup.
type Resolution struct {
	Host        string
	Addrs       []netip.Addr
	Cached      bool
	TTL         time.Duration
	ExpiresAt   time.Time
	Duration    time.Duration
	Source      string
	AnswerCount int
}

// ResolverConfig configures SecureResolver.
type ResolverConfig struct {
	Resolver        HostResolver
	Timeout         time.Duration
	MaxAddrs        int
	Policy          *AddressPolicy
	CacheTTL        time.Duration
	MaxCacheTTL     time.Duration
	MaxCacheEntries int
	Now             func() time.Time
}

type cacheEntry struct {
	key       string
	addrs     []netip.Addr
	expiresAt time.Time
	elem      *list.Element
}

// SecureResolver resolves hostnames through one controlled pipeline: bounded
// timeout, bounded answer count, malformed-answer rejection, full validation of
// every returned address, fail-closed rejection of mixed public/prohibited
// answers, and an optional bounded TTL-respecting cache that never serves
// expired entries.
type SecureResolver struct {
	resolver    HostResolver
	timeout     time.Duration
	maxAddrs    int
	policy      *AddressPolicy
	cacheTTL    time.Duration
	maxCacheTTL time.Duration
	maxEntries  int
	now         func() time.Time

	mu      sync.Mutex
	cache   map[string]*cacheEntry
	lru     *list.List
	sfMu    sync.Mutex
	sfCalls map[string]*resolveCall
}

type resolveCall struct {
	done chan struct{}
	res  Resolution
	err  error
}

// NewResolver constructs a SecureResolver with secure defaults.
func NewResolver(cfg ResolverConfig) *SecureResolver {
	r := cfg.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultResolveTimeout
	}
	maxAddrs := cfg.MaxAddrs
	if maxAddrs <= 0 {
		maxAddrs = defaultMaxAddrs
	}
	maxCacheTTL := cfg.MaxCacheTTL
	if maxCacheTTL <= 0 {
		maxCacheTTL = defaultMaxCacheTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	policy := cfg.Policy
	if policy == nil {
		policy = DefaultAddressPolicy()
	}
	return &SecureResolver{
		resolver:    r,
		timeout:     timeout,
		maxAddrs:    maxAddrs,
		policy:      policy,
		cacheTTL:    cfg.CacheTTL,
		maxCacheTTL: maxCacheTTL,
		maxEntries:  cfg.MaxCacheEntries,
		now:         nowFn,
		cache:       make(map[string]*cacheEntry),
		lru:         list.New(),
		sfCalls:     make(map[string]*resolveCall),
	}
}

// Policy returns the resolver's address policy.
func (r *SecureResolver) Policy() *AddressPolicy {
	if r == nil {
		return DefaultAddressPolicy()
	}
	return r.policy
}

// ValidateHostname normalizes and validates a DNS hostname token.
func ValidateHostname(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", &Error{Kind: ErrorInvalidHost, Host: raw, Reason: "empty hostname"}
	}
	host = strings.TrimSuffix(host, ".")
	host = strings.ToLower(host)
	if len(host) == 0 || len(host) > defaultMaxHostLength {
		return "", &Error{Kind: ErrorInvalidHost, Host: raw, Reason: "hostname length is out of range"}
	}
	if strings.ContainsAny(host, "%/\\?#@[] \t\r\n") {
		return "", &Error{Kind: ErrorInvalidHost, Host: host, Reason: "hostname contains a prohibited character or zone identifier"}
	}
	if strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return "", &Error{Kind: ErrorInvalidHost, Host: host, Reason: "hostname has an empty DNS label"}
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c < 0x21 || c == 0x7f {
			return "", &Error{Kind: ErrorInvalidHost, Host: host, Reason: "hostname contains a control character"}
		}
	}
	return host, nil
}

// Resolve resolves host and returns only validated addresses. Every returned
// address is validated; if any answer is prohibited the whole resolution fails
// closed.
func (r *SecureResolver) Resolve(ctx context.Context, host string) (Resolution, error) {
	start := time.Now()
	if r == nil {
		return Resolution{Host: host}, &Error{Kind: ErrorLookup, Host: host, Reason: "resolver is not initialized"}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	trimmed := strings.TrimSpace(host)
	if addr, err := ParseAddr(trimmed); err == nil {
		if err := r.policy.Check(addr.Unmap()); err != nil {
			return Resolution{Host: trimmed, Duration: time.Since(start)}, blockedError(trimmed, err)
		}
		return Resolution{
			Host:        trimmed,
			Addrs:       []netip.Addr{addr.Unmap()},
			Duration:    time.Since(start),
			Source:      "literal",
			AnswerCount: 1,
		}, nil
	}

	normHost, err := ValidateHostname(trimmed)
	if err != nil {
		return Resolution{Host: normHost, Duration: time.Since(start)}, err
	}

	if cached, ok := r.cacheGet(normHost); ok {
		return Resolution{
			Host:        normHost,
			Addrs:       cached.addrs,
			Cached:      true,
			ExpiresAt:   cached.expiresAt,
			Duration:    time.Since(start),
			Source:      "cache",
			AnswerCount: len(cached.addrs),
		}, nil
	}

	// Coalesce concurrent uncached lookups for the same hostname.
	r.sfMu.Lock()
	if r.sfCalls == nil {
		r.sfCalls = make(map[string]*resolveCall)
	}
	if call, ok := r.sfCalls[normHost]; ok {
		r.sfMu.Unlock()
		select {
		case <-call.done:
			return call.res, call.err
		case <-ctx.Done():
			return Resolution{Host: normHost, Duration: time.Since(start)}, classifyLookupError(normHost, ctx, ctx, ctx.Err())
		}
	}
	call := &resolveCall{done: make(chan struct{})}
	r.sfCalls[normHost] = call
	r.sfMu.Unlock()

	call.res, call.err = r.resolveUncached(ctx, normHost, start)
	close(call.done)

	r.sfMu.Lock()
	delete(r.sfCalls, normHost)
	r.sfMu.Unlock()

	return call.res, call.err
}

func (r *SecureResolver) resolveUncached(ctx context.Context, normHost string, start time.Time) (Resolution, error) {

	lookupCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	var raw []string
	var ttl time.Duration
	var lookupErr error
	if ttlResolver, ok := r.resolver.(TTLResolver); ok {
		raw, ttl, lookupErr = ttlResolver.LookupHostTTL(lookupCtx, normHost)
	} else {
		raw, lookupErr = r.resolver.LookupHost(lookupCtx, normHost)
	}
	if lookupErr != nil {
		return Resolution{Host: normHost, Duration: time.Since(start)}, classifyLookupError(normHost, lookupCtx, ctx, lookupErr)
	}
	if len(raw) == 0 {
		return Resolution{Host: normHost, Duration: time.Since(start)}, &Error{
			Kind: ErrorEmpty, Host: normHost,
			Reason: fmt.Sprintf("DNS resolution for %q returned no addresses", normHost),
		}
	}
	if len(raw) > r.maxAddrs {
		return Resolution{Host: normHost, Duration: time.Since(start)}, &Error{
			Kind: ErrorTooMany, Host: normHost,
			Reason: fmt.Sprintf("DNS resolution for %q returned %d addresses, above the limit of %d", normHost, len(raw), r.maxAddrs),
		}
	}

	addrs := make([]netip.Addr, 0, len(raw))
	seen := make(map[netip.Addr]struct{}, len(raw))
	for _, entry := range raw {
		addr, perr := ParseAddr(entry)
		if perr != nil || addr.Zone() != "" {
			return Resolution{Host: normHost, Duration: time.Since(start)}, &Error{
				Kind: ErrorMalformed, Host: normHost,
				Reason: fmt.Sprintf("DNS resolution for %q returned a malformed address", normHost),
			}
		}
		addr = addr.Unmap()
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		return Resolution{Host: normHost, Duration: time.Since(start)}, &Error{
			Kind: ErrorEmpty, Host: normHost,
			Reason: fmt.Sprintf("DNS resolution for %q returned no valid addresses", normHost),
		}
	}
	for _, addr := range addrs {
		if err := r.policy.Check(addr); err != nil {
			return Resolution{Host: normHost, Duration: time.Since(start)}, blockedError(normHost, err)
		}
	}

	res := Resolution{
		Host:        normHost,
		Addrs:       addrs,
		Duration:    time.Since(start),
		Source:      "resolver",
		AnswerCount: len(raw),
	}
	if r.maxEntries > 0 {
		effectiveTTL := ttl
		if effectiveTTL <= 0 {
			effectiveTTL = r.cacheTTL
		}
		if effectiveTTL > r.maxCacheTTL {
			effectiveTTL = r.maxCacheTTL
		}
		if effectiveTTL > 0 {
			res.TTL = effectiveTTL
			res.ExpiresAt = r.now().Add(effectiveTTL)
			r.cachePut(normHost, addrs, res.ExpiresAt)
		}
	}
	return res, nil
}

func blockedError(host string, err error) *Error {
	var be *BlockedError
	if errors.As(err, &be) {
		return &Error{
			Kind:   ErrorBlocked,
			Host:   host,
			Reason: fmt.Sprintf("DNS answer for %q rejected: %s", host, be.Reason),
			Class:  be.Class,
			Addr:   be.Addr,
		}
	}
	return &Error{Kind: ErrorBlocked, Host: host, Reason: fmt.Sprintf("DNS answer for %q rejected", host)}
}

func classifyLookupError(host string, lookupCtx, parent context.Context, err error) *Error {
	switch {
	case errors.Is(lookupCtx.Err(), context.DeadlineExceeded) && parent.Err() == nil:
		return &Error{Kind: ErrorTimeout, Host: host, Reason: fmt.Sprintf("DNS resolution for %q timed out", host), Err: err}
	case errors.Is(parent.Err(), context.Canceled), errors.Is(lookupCtx.Err(), context.Canceled):
		return &Error{Kind: ErrorCancelled, Host: host, Reason: fmt.Sprintf("DNS resolution for %q cancelled", host), Err: err}
	case errors.Is(lookupCtx.Err(), context.DeadlineExceeded):
		return &Error{Kind: ErrorTimeout, Host: host, Reason: fmt.Sprintf("DNS resolution for %q timed out", host), Err: err}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return &Error{Kind: ErrorTimeout, Host: host, Reason: fmt.Sprintf("DNS resolution for %q timed out", host), Err: err}
		}
		if dnsErr.IsNotFound {
			return &Error{Kind: ErrorNXDomain, Host: host, Reason: fmt.Sprintf("DNS resolution for %q failed: host not found", host), Err: err}
		}
	}
	return &Error{Kind: ErrorLookup, Host: host, Reason: fmt.Sprintf("DNS resolution for %q failed", host), Err: err}
}

func (r *SecureResolver) cacheGet(host string) (cacheEntry, bool) {
	if r.maxEntries <= 0 {
		return cacheEntry{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.cache[host]
	if !ok {
		return cacheEntry{}, false
	}
	if !r.now().Before(entry.expiresAt) {
		r.lru.Remove(entry.elem)
		delete(r.cache, host)
		return cacheEntry{}, false
	}
	r.lru.MoveToFront(entry.elem)
	return cacheEntry{key: entry.key, addrs: append([]netip.Addr(nil), entry.addrs...), expiresAt: entry.expiresAt}, true
}

func (r *SecureResolver) cachePut(host string, addrs []netip.Addr, expiresAt time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.cache[host]; ok {
		existing.addrs = append(existing.addrs[:0], addrs...)
		existing.expiresAt = expiresAt
		r.lru.MoveToFront(existing.elem)
		return
	}
	for r.lru.Len() >= r.maxEntries {
		oldest := r.lru.Back()
		if oldest == nil {
			break
		}
		entry := oldest.Value.(*cacheEntry)
		r.lru.Remove(oldest)
		delete(r.cache, entry.key)
	}
	entry := &cacheEntry{key: host, addrs: append([]netip.Addr(nil), addrs...), expiresAt: expiresAt}
	entry.elem = r.lru.PushFront(entry)
	r.cache[host] = entry
}

// CacheLen reports the current number of cached entries (diagnostics/tests).
func (r *SecureResolver) CacheLen() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.cache)
}
