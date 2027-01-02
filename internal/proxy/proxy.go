// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/certgen"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/enforce"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/protocol"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/reqpolicy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/responseencoding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/shield"
)

const (
	TransportFetch     = "fetch"
	TransportForward   = "forward"
	TransportConnect   = "connect"
	TransportWebSocket = "websocket"
	maxRedirects       = 10
)

// redirectBlockedError carries the enforcement decision for a redirect hop
// rejected by CheckRedirect so the fetch handler can return a policy block
// instead of a generic upstream error.
type redirectBlockedError struct {
	decision decision.Decision
}

func (e *redirectBlockedError) Error() string {
	if e == nil {
		return "redirect blocked"
	}
	return fmt.Sprintf("redirect blocked (%s): %s", e.decision.ReasonCode, e.decision.Summary)
}

// Proxy implements Watchman's combined Fetch, Forward HTTP, CONNECT Tunnel,
// optional TLS Interception, and WebSocket proxy HTTP server.
type Proxy struct {
	mu            sync.RWMutex
	cfg           *config.Config
	Scanner       *scanner.Scanner
	scannerPtr    atomic.Pointer[scanner.Scanner]
	Logger        *audit.Logger
	Engine        *enforce.Engine
	Adapter       decision.EnforcementAdapter
	Evidence      decision.EvidenceRecorder
	customAdapter bool
	Conns         *killswitch.ConnRegistry
	CertCache     *certgen.CertCache
	Sessions      *session.Store
	UpstreamCAs   *x509.CertPool // optional custom trust store for MITM testing/enterprise CAs
	policyPtr     atomic.Pointer[proxyPolicySnapshot]
	shieldEngine  *shield.Engine
	cardBaseline  *mcp.CardBaseline
	wsSem         chan struct{}
	tunnelSem     chan struct{}
	httpSem       chan struct{}
}

// Option customizes Proxy construction.
type Option func(*Proxy)

// WithEngine attaches a shared Phase 4 enforcement Engine to the proxy.
func WithEngine(eng *enforce.Engine) Option {
	return func(p *Proxy) {
		p.Engine = eng
		if eng != nil {
			p.Adapter = eng
			p.Evidence = eng
			p.customAdapter = true
			if eng.Sessions != nil {
				p.Sessions = eng.Sessions
			}
			if cr := eng.ConnRegistry(); cr != nil {
				p.Conns = cr
			}
		}
	}
}

// WithEvidenceRecorder attaches an explicit Phase 5 EvidenceRecorder.
func WithEvidenceRecorder(rec decision.EvidenceRecorder) Option {
	return func(p *Proxy) {
		p.Evidence = rec
	}
}

// WithEnforcementAdapter overrides the EnforcementAdapter directly (for custom hooks/tests).
func WithEnforcementAdapter(a decision.EnforcementAdapter) Option {
	return func(p *Proxy) {
		p.Adapter = a
		if rec, ok := a.(decision.EvidenceRecorder); ok && p.Evidence == nil {
			p.Evidence = rec
		}
		p.customAdapter = true
	}
}

// WithCertCache injects a preconfigured TLS MITM CA certificate cache.
func WithCertCache(cc *certgen.CertCache) Option {
	return func(p *Proxy) { p.CertCache = cc }
}

// WithUpstreamRootCAs configures custom trusted CAs when verifying TLS upstreams under MITM.
func WithUpstreamRootCAs(pool *x509.CertPool) Option {
	return func(p *Proxy) { p.UpstreamCAs = pool }
}

// New initializes a production Proxy over Watchman's Phase 2 scanner.
func New(cfg *config.Config, sc *scanner.Scanner, logger *audit.Logger, opts ...Option) (*Proxy, error) {
	if cfg == nil {
		cfg = config.Defaults()
	}
	maxWS := cfg.WebSocketProxy.MaxConcurrentConnections
	if maxWS <= 0 {
		maxWS = 128
	}
	maxHTTP := cfg.RuntimeLimits.MaxConcurrentHTTPRequests
	if maxHTTP <= 0 {
		maxHTTP = 512
	}
	p := &Proxy{
		cfg:          cfg,
		Scanner:      sc,
		Logger:       logger,
		Sessions:     session.NewStore(session.StoreOptions{MaxSessions: max(256, cfg.SessionProfiling.MaxSessions)}),
		Conns:        killswitch.NewConnRegistry(),
		shieldEngine: shield.NewEngine(),
		cardBaseline: mcp.NewCardBaseline(),
		wsSem:        make(chan struct{}, maxWS),
		tunnelSem:    make(chan struct{}, maxConcurrentTunnels),
		httpSem:      make(chan struct{}, maxHTTP),
	}
	for _, o := range opts {
		if o != nil {
			o(p)
		}
	}
	if !p.customAdapter {
		eng, err := enforce.New(cfg, enforce.Options{
			KillSwitch: killswitch.New(cfg, killswitch.Options{
				ConnRegistry: p.Conns,
				Audit:        logger,
			}),
			Sessions: p.Sessions,
			Audit:    logger,
		})
		if err != nil {
			return nil, err
		}
		p.Engine = eng
		p.Adapter = eng
		if p.Evidence == nil {
			p.Evidence = eng
		}
	}
	p.scannerPtr.Store(sc)
	if err := p.setupRequestPolicy(cfg); err != nil {
		return nil, err
	}
	if cfg.TLSInterception.Enabled && p.CertCache == nil {
		caCert, caKey, err := certgen.LoadCA(cfg.TLSInterception.CACertPath, cfg.TLSInterception.CAKeyPath)
		if err != nil {
			return nil, fmt.Errorf("tls interception CA load: %w", err)
		}
		ttl, _ := time.ParseDuration(cfg.TLSInterception.CertTTL)
		cc, err := certgen.NewCertCache(caCert, caKey, ttl, cfg.TLSInterception.CertCacheSize)
		if err != nil {
			return nil, err
		}
		p.CertCache = cc
	}
	return p, nil
}

// proxyPolicySnapshot binds one immutable config with its compiled request
// policy matcher so concurrent reloads never mix old and new policy state.
type proxyPolicySnapshot struct {
	cfg     *config.Config
	matcher *reqpolicy.Matcher
	scanner *scanner.Scanner
}

// UpdateConfig validates and atomically swaps config, compiled request_policy,
// scanner, and enforcement policy on hot-reload. Any validation or engine reload
// failure leaves the previous policy intact.
func (p *Proxy) UpdateConfig(cfg *config.Config, sc *scanner.Scanner) error {
	if p == nil {
		return errors.New("proxy: nil proxy")
	}
	if cfg == nil {
		return errors.New("proxy: nil config")
	}
	candidate := cfg.Clone()
	if candidate == nil {
		return errors.New("proxy: nil config")
	}
	if err := candidate.Validate(); err != nil {
		return fmt.Errorf("proxy: invalid config: %w", err)
	}
	oldCfg := p.effectiveConfig()
	if oldCfg != nil && tlsInterceptionCAChanged(oldCfg, candidate) {
		return errors.New("proxy: changing tls_interception CA/cache settings requires restart")
	}
	if candidate.TLSInterception.Enabled && p.CertCache == nil {
		return errors.New("proxy: tls_interception is enabled but no CA certificate cache is loaded; restart with a valid CA")
	}
	m, err := reqpolicy.NewMatcher(candidate.RequestPolicy)
	if err != nil {
		return err
	}
	p.mu.Lock()
	eng := p.Engine
	custom := p.customAdapter
	p.mu.Unlock()
	if eng != nil {
		if err := eng.UpdateConfigWithActor(candidate, "proxy_reload", "proxy configuration update"); err != nil {
			return err
		}
	}
	currentScanner := p.scanner()
	if sc != nil {
		currentScanner = sc
	}
	snap := &proxyPolicySnapshot{cfg: candidate, matcher: m, scanner: currentScanner}
	p.mu.Lock()
	p.cfg = candidate
	if sc != nil {
		p.Scanner = sc
	}
	if !custom && eng == nil {
		p.Adapter = decision.BoundaryAdapter{Enforce: candidate.Enforce}
	}
	p.mu.Unlock()
	p.policyPtr.Store(snap)
	return nil
}

func tlsInterceptionCAChanged(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	o, n := oldCfg.TLSInterception, newCfg.TLSInterception
	return o.Enabled != n.Enabled || o.CACertPath != n.CACertPath || o.CAKeyPath != n.CAKeyPath ||
		o.CertTTL != n.CertTTL || o.CertCacheSize != n.CertCacheSize
}

func (p *Proxy) setupRequestPolicy(cfg *config.Config) error {
	m, err := reqpolicy.NewMatcher(cfg.RequestPolicy)
	if err != nil {
		return err
	}
	p.policyPtr.Store(&proxyPolicySnapshot{cfg: cfg, matcher: m, scanner: p.scanner()})
	return nil
}

// ReqPolicy returns the active compiled request_policy Matcher.
func (p *Proxy) ReqPolicy() *reqpolicy.Matcher {
	if snap := p.policyPtr.Load(); snap != nil {
		return snap.matcher
	}
	return nil
}

func (p *Proxy) scanner() *scanner.Scanner {
	if snap := p.policyPtr.Load(); snap != nil && snap.scanner != nil {
		return snap.scanner
	}
	if sc := p.scannerPtr.Load(); sc != nil {
		return sc
	}
	return p.Scanner
}

func (p *Proxy) effectiveConfig() *config.Config {
	if snap := p.policyPtr.Load(); snap != nil && snap.cfg != nil {
		return snap.cfg
	}
	p.mu.RLock()
	cfg := p.cfg
	p.mu.RUnlock()
	if cfg != nil {
		return cfg
	}
	return config.Defaults()
}

func (p *Proxy) applyAdapter(ctx context.Context, d decision.Decision) decision.Decision {
	p.mu.RLock()
	adapter := p.Adapter
	p.mu.RUnlock()
	if adapter != nil {
		out, err := adapter.Apply(ctx, d)
		if err != nil {
			return decision.Block(d.Transport, d.Layer, blockreason.InternalError, err.Error())
		}
		return out
	}
	return d
}

// ServeHTTP dispatches CONNECT, WebSocket upgrades, Forward proxy requests,
// Fetch proxy endpoints (/fetch, /healthz), cleanly enforcing Phase 4 KillSwitch & Containment.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := protocol.ValidateRequest(r); err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("protocol").WithRequestID(r.Header.Get("X-Request-Id")), http.StatusBadRequest, "malformed or ambiguous HTTP request rejected by Watchman")
		return
	}
	transport := p.classifyHTTPTransport(r)
	if !p.authorizeIngressHTTP(w, r, transport) {
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if isWebSocketUpgrade(r) {
		p.handleWebSocket(w, r, "")
		return
	}
	if r.URL.IsAbs() {
		p.handleForwardHTTP(w, r)
		return
	}
	switch r.URL.Path {
	case "/healthz", "/health":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","service":"watchman"}` + "\n"))
	case "/fetch":
		p.handleFetch(w, r)
	default:
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityLow, blockreason.RetryNever).WithLayer("proxy"), http.StatusNotFound, "unknown watchman proxy endpoint")
	}
}

func (p *Proxy) classifyHTTPTransport(r *http.Request) string {
	switch {
	case r.Method == http.MethodConnect:
		return TransportConnect
	case isWebSocketUpgrade(r):
		return TransportWebSocket
	case r.URL != nil && r.URL.IsAbs():
		return TransportForward
	case r.URL != nil && r.URL.Path == "/fetch":
		return TransportFetch
	default:
		return "proxy"
	}
}

func extractRequestIdentities(r *http.Request) (sessionID, agentID, approvalID string) {
	if r == nil {
		return "", "", ""
	}
	sid := strings.TrimSpace(r.Header.Get("X-Watchman-Session-Token"))
	if sid == "" {
		sid = strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	}
	if sid != "" && session.ValidateID(sid) != nil {
		sid = ""
	}
	aid := strings.TrimSpace(r.Header.Get(config.WatchmanAgentHeader))
	apv := strings.TrimSpace(r.Header.Get("X-Watchman-Approval-ID"))
	return sid, aid, apv
}

func withProxyActionContext(ctx context.Context, r *http.Request, transport, target string, body []byte) context.Context {
	sessID, agentID, approvalID := extractRequestIdentities(r)
	ac := decision.ActionContext{
		SessionID:  sessID,
		AgentID:    agentID,
		Transport:  transport,
		Target:     target,
		ApprovalID: approvalID,
	}
	if r != nil {
		ac.Action = r.Method
		ac.ClientIP = r.RemoteAddr
	}
	if len(body) > 0 {
		ac.ArgsDigest = approval.CanonicalPayloadDigest(body)
	}
	return decision.WithActionContext(ctx, ac)
}

func (p *Proxy) authorizeIngressHTTP(w http.ResponseWriter, r *http.Request, transport string) bool {
	if p == nil || p.Engine == nil {
		return true
	}
	sessID, agentID, _ := extractRequestIdentities(r)
	if d, ok := p.Engine.AuthorizeHTTPRequest(r, sessID, agentID, transport); !ok {
		if apvID := d.Metadata[decision.MetaApprovalID]; apvID != "" {
			w.Header().Set("X-Watchman-Approval-ID", apvID)
		}
		blockreason.WriteJSONError(w, d.BlockInfo(r.Header.Get("X-Request-Id")), http.StatusForbidden, "request denied by Watchman enforcement")
		return false
	}
	return true
}

func (p *Proxy) acquireHTTPSem(w http.ResponseWriter, r *http.Request, transportName string) (func(), bool) {
	if p == nil || p.httpSem == nil {
		return func() {}, true
	}
	select {
	case p.httpSem <- struct{}{}:
		return func() { <-p.httpSem }, true
	default:
		reqID := ""
		if r != nil {
			reqID = r.Header.Get("X-Request-Id")
		}
		d := decision.Block(transportName, "ratelimit", blockreason.RateLimit, "too many concurrent HTTP requests")
		if r != nil {
			_ = p.emitDecision(r.Context(), "http_concurrency_limit", r.Method, r.URL.String(), reqID, d, "blocked")
		}
		blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusTooManyRequests, "too many concurrent HTTP requests")
		return nil, false
	}
}

func (p *Proxy) newBoundedTransport(dialFn func(context.Context, string, string) (net.Conn, error), respHeaderTimeout time.Duration) *http.Transport {
	if respHeaderTimeout <= 0 {
		respHeaderTimeout = 15 * time.Second
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialFn,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		MaxConnsPerHost:       64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
	}
}

func (p *Proxy) handleFetch(w http.ResponseWriter, r *http.Request) {
	releaseHTTP, ok := p.acquireHTTPSem(w, r, TransportFetch)
	if !ok {
		return
	}
	defer releaseHTTP()
	cfg := p.effectiveConfig()
	reqID := r.Header.Get("X-Request-Id")

	var targetURL string
	switch r.Method {
	case http.MethodGet:
		targetURL = strings.TrimSpace(r.URL.Query().Get("url"))
	case http.MethodPost:
		var body struct {
			URL string `json:"url"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityLow, blockreason.RetryModified).WithLayer("fetch").WithRequestID(reqID), http.StatusBadRequest, "invalid JSON fetch request")
			return
		}
		targetURL = strings.TrimSpace(body.URL)
	default:
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityLow, blockreason.RetryNever).WithLayer("fetch"), http.StatusMethodNotAllowed, "GET or POST required")
		return
	}
	if targetURL == "" {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityLow, blockreason.RetryModified).WithLayer("fetch").WithRequestID(reqID), http.StatusBadRequest, "missing target url")
		return
	}

	fetchCtx := withProxyActionContext(r.Context(), r, TransportFetch, targetURL, nil)
	res := p.scanner().Scan(fetchCtx, targetURL)
	d := p.applyAdapter(fetchCtx, decision.FromScannerResult(res, targetURL, TransportFetch))
	if eErr := p.emitDecision(fetchCtx, "fetch_url", r.Method, targetURL, reqID, d, evidenceOutcomeFor(d, false)); eErr != nil && d.Allowed {
		d = decision.Block(TransportFetch, "evidence", blockreason.EvidenceFailure, eErr.Error())
		blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusForbidden, "fetch blocked: durable evidence persistence failed")
		return
	}
	if !d.Allowed {
		if apvID := d.Metadata[decision.MetaApprovalID]; apvID != "" {
			w.Header().Set("X-Watchman-Approval-ID", apvID)
		}
		blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusForbidden, "fetch blocked by Watchman security policy")
		return
	}

	snap, hasSnap := SnapshotFromResult(targetURL, res)
	var snapPtr *scanner.DialScanSnapshot
	if hasSnap {
		snapPtr = &snap
	}
	timeout := time.Duration(cfg.FetchProxy.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	dialSnapshot := NewDialSnapshotHolder(snapPtr)
	tr := p.newBoundedTransport(SafeDialContextWithHolder(p.scanner(), 10*time.Second, snapPtr, dialSnapshot), timeout)
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			nextURL := ""
			if nextReq != nil && nextReq.URL != nil {
				nextURL = nextReq.URL.String()
			}
			if len(via) >= maxRedirects {
				block := decision.Block(TransportFetch, "redirect", blockreason.BadRequest, "stopped after too many redirects")
				_ = p.emitDecision(fetchCtx, "fetch_redirect", r.Method, nextURL, reqID, block, "blocked")
				return &redirectBlockedError{decision: block}
			}
			if err := validateRedirectDestination(nextReq, via); err != nil {
				block := decision.Block(TransportFetch, "redirect", blockreason.BadRequest, err.Error())
				_ = p.emitDecision(fetchCtx, "fetch_redirect", r.Method, nextURL, reqID, block, "blocked")
				return &redirectBlockedError{decision: block}
			}
			hopCtx := withProxyActionContext(nextReq.Context(), r, TransportFetch, nextURL, nil)
			rRes := p.scanner().Scan(hopCtx, nextURL)
			rd := p.applyAdapter(hopCtx, decision.FromScannerResult(rRes, nextURL, TransportFetch))
			if eErr := p.emitDecision(hopCtx, "fetch_redirect", r.Method, nextURL, reqID, rd, evidenceOutcomeFor(rd, false)); eErr != nil && rd.Allowed {
				evBlock := decision.Block(TransportFetch, "evidence", blockreason.EvidenceFailure, eErr.Error())
				return &redirectBlockedError{decision: evBlock}
			}
			if !rd.Allowed {
				return &redirectBlockedError{decision: rd}
			}
			attachMediationHeader(cfg, nextReq.Header, nextReq.Method, string(rd.Verdict), r.Header.Get(config.WatchmanAgentHeader), reqID, len(via))
			if rSnap, ok := SnapshotFromResult(nextURL, rRes); ok {
				dialSnapshot.Set(&rSnap)
				*nextReq = *nextReq.WithContext(ContextWithDialSnapshot(nextReq.Context(), rSnap))
			} else {
				// Clear any stale snapshot so the dialer re-resolves and validates
				// the new destination fail-closed instead of reusing old pins.
				dialSnapshot.Set(nil)
				*nextReq = *nextReq.WithContext(ContextWithDialSnapshot(nextReq.Context(), scanner.DialScanSnapshot{}))
			}
			return nil
		},
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryModified).WithLayer("fetch"), http.StatusBadRequest, "invalid target URL")
		return
	}
	if cfg.FetchProxy.UserAgent != "" {
		upReq.Header.Set("User-Agent", cfg.FetchProxy.UserAgent)
	}
	responseencoding.RequestIdentity(upReq.Header)
	attachMediationHeader(cfg, upReq.Header, r.Method, "allow", r.Header.Get(config.WatchmanAgentHeader), reqID, 0)

	resp, err := client.Do(upReq)
	if err != nil {
		var redirectBlock *redirectBlockedError
		if errors.As(err, &redirectBlock) {
			blockreason.WriteJSONError(w, redirectBlock.decision.BlockInfo(reqID), http.StatusForbidden, "fetch redirect blocked by Watchman security policy")
			return
		}
		var dialBlock *DialBlockError
		if errors.As(err, &dialBlock) {
			failURL := targetURL
			var urlErr *url.Error
			if errors.As(err, &urlErr) && urlErr.URL != "" {
				failURL = urlErr.URL
			}
			_ = p.emitDecision(fetchCtx, "fetch_dial_blocked", r.Method, failURL, reqID, decision.Block(TransportFetch, "ssrf", dialBlock.Reason, dialBlock.Detail), "blocked")
			blockreason.WriteJSONError(w, blockreason.New(dialBlock.Reason, blockreason.SeverityCritical, blockreason.RetryNever).WithLayer("ssrf").WithRequestID(reqID), http.StatusForbidden, "fetch dial blocked: "+string(dialBlock.Reason))
			return
		}
		blockreason.WriteJSONError(w, blockreason.New(blockreason.ResponseIncomplete, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("fetch").WithRequestID(reqID), http.StatusBadGateway, "upstream fetch failed: "+redact.SanitizeLogString(err.Error()))
		return
	}
	defer resp.Body.Close()
	if verr := protocol.ValidateResponse(resp); verr != nil {
		d := p.applyAdapter(fetchCtx, decision.Block(TransportFetch, "http_protocol", blockreason.BadRequest, "malformed or ambiguous upstream HTTP response"))
		_ = p.emitDecision(fetchCtx, "fetch_response", r.Method, targetURL, reqID, d, "blocked")
		blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusBadGateway, "upstream HTTP response rejected by Watchman protocol validation")
		return
	}

	finalURL := targetURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	maxBytes := int64(cfg.FetchProxy.MaxResponseMB) * 1024 * 1024
	parsedURL, _ := url.Parse(finalURL)
	host := ""
	if parsedURL != nil {
		host = parsedURL.Hostname()
	}

	respDec, body, ct, err := p.InspectHTTPResponse(fetchCtx, resp, host, maxBytes, TransportFetch)
	if err != nil || !respDec.Allowed {
		if respDec.Allowed {
			respDec = decision.Block(TransportFetch, "response", blockreason.ResponseIncomplete, "upstream fetch read failed")
		}
		_ = p.emitDecision(fetchCtx, "fetch_response", r.Method, finalURL, reqID, respDec, "blocked")
		blockreason.WriteJSONError(w, respDec.BlockInfo(reqID), http.StatusForbidden, "fetched response blocked by Watchman security policy")
		return
	}
	if eErr := p.recordEvidenceOnly(fetchCtx, "fetch_response", r.Method, finalURL, reqID, respDec, "executed"); eErr != nil {
		evBlock := decision.Block(TransportFetch, "evidence", blockreason.EvidenceFailure, eErr.Error())
		blockreason.WriteJSONError(w, evBlock.BlockInfo(reqID), http.StatusForbidden, "fetched response blocked: durable evidence persistence failed")
		return
	}

	outText := string(body)
	if isHTMLContentType(ct) {
		vis, _ := shield.ExtractTextAndTraps(body)
		if vis != "" {
			outText = vis
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(resp.StatusCode)
	_ = json.NewEncoder(w).Encode(struct {
		URL         string `json:"url"`
		Status      int    `json:"status"`
		ContentType string `json:"content_type"`
		Content     string `json:"content"`
	}{
		URL:         redact.URL(targetURL),
		Status:      resp.StatusCode,
		ContentType: ct,
		Content:     outText,
	})
}

func (p *Proxy) logDecision(evType, method, target, reqID string, d decision.Decision) {
	if p.Logger != nil {
		p.Logger.LogDecision(evType, method, target, "", reqID, d)
	}
}

func (p *Proxy) emitDecision(ctx context.Context, evType, method, target, reqID string, d decision.Decision, outcome string) error {
	p.logDecision(evType, method, target, reqID, d)
	err := p.recordEvidenceOnly(ctx, evType, method, target, reqID, d, outcome)
	p.logEvidenceFailure(d.Transport, reqID, err)
	return err
}

// logEvidenceFailure records evidence-persistence errors that would otherwise
// be discarded at call sites that cannot change the response anymore. The
// enforce.Engine logs its own persistence errors, so skip duplicate logging.
func (p *Proxy) logEvidenceFailure(transport, reqID string, err error) {
	if p == nil || err == nil || p.Logger == nil {
		return
	}
	if eng, ok := p.Evidence.(*enforce.Engine); ok && eng != nil && eng == p.Engine {
		return
	}
	if transport == "" {
		transport = "proxy"
	}
	p.Logger.Log(audit.Event{
		Type:       "evidence_persist_error",
		Transport:  transport,
		Verdict:    decision.VerdictBlock,
		Layer:      "evidence",
		ReasonCode: blockreason.EvidenceFailure,
		RequestID:  reqID,
		Message:    redact.SanitizeLogString(err.Error()),
	})
}

func (p *Proxy) recordEvidenceOnly(ctx context.Context, evType, method, target, reqID string, d decision.Decision, outcome string) error {
	if p == nil {
		return nil
	}
	rec := p.Evidence
	if rec == nil {
		if er, ok := p.Adapter.(decision.EvidenceRecorder); ok {
			rec = er
		}
	}
	if rec == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		base := context.Background()
		if ctx != nil {
			base = context.WithoutCancel(ctx)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(base, 2*time.Second)
		defer cancel()
	}
	return rec.RecordDecision(ctx, decision.EvidenceInput{
		EventType: evType,
		Operation: method,
		Target:    target,
		Outcome:   outcome,
		RequestID: reqID,
		Decision:  d,
	})
}

func evidenceOutcomeFor(d decision.Decision, executedOnAllow bool) string {
	switch d.Verdict {
	case decision.VerdictAllow, decision.VerdictWarn:
		if executedOnAllow {
			return "executed"
		}
		return "allowed"
	case decision.VerdictRequireApproval:
		return "approval_required"
	case decision.VerdictContain:
		return "contained"
	case decision.VerdictKillSwitch:
		return "kill_switched"
	default:
		return "blocked"
	}
}
