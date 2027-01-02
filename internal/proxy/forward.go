// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/protocol"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/responseencoding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

const maxConcurrentTunnels = 1024

func normalizeConnectTarget(rawTarget string) (host, port, scanURL string, ok bool) {
	target := strings.TrimSpace(rawTarget)
	if _, _, err := net.SplitHostPort(target); err != nil {
		bare := strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
		target = net.JoinHostPort(bare, "443")
	}
	h, p, err := net.SplitHostPort(target)
	if err != nil || h == "" || p == "" {
		return "", "", "", false
	}
	num, convErr := strconv.ParseUint(p, 10, 16)
	if convErr != nil || num == 0 {
		return "", "", "", false
	}
	return h, p, "https://" + net.JoinHostPort(h, p) + "/", true
}

func isConnectPortAllowed(portStr string, allowed []int) bool {
	if len(allowed) == 0 {
		return true
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return false
	}
	for _, a := range allowed {
		if a == port {
			return true
		}
	}
	return false
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	cfg := p.effectiveConfig()
	reqID := r.Header.Get("X-Request-Id")

	if !cfg.ForwardProxy.Enabled {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryNever).WithLayer("forward_proxy").WithRequestID(reqID), http.StatusForbidden, "forward_proxy is disabled")
		return
	}

	host, port, scanURL, ok := normalizeConnectTarget(r.Host)
	if !ok {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryModified).WithLayer("forward_proxy").WithRequestID(reqID), http.StatusBadRequest, "malformed CONNECT target")
		return
	}
	if !isConnectPortAllowed(port, cfg.ForwardProxy.ConnectPorts) {
		info := blockreason.New(blockreason.ConnectPortNotAllowed, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("forward_proxy").WithRequestID(reqID)
		_ = p.emitDecision(r.Context(), "connect_port", r.Method, scanURL, reqID, decision.Block(TransportConnect, "forward_proxy", blockreason.ConnectPortNotAllowed, "CONNECT port not permitted"), "blocked")
		blockreason.WriteJSONError(w, info, http.StatusForbidden, fmt.Sprintf("CONNECT port %s not allowed", port))
		return
	}

	connCtx := withProxyActionContext(r.Context(), r, TransportConnect, scanURL, nil)
	normHost := destination.NormalizeHost(host)
	tlsConfigured := cfg.TLSInterception.Enabled
	passthroughDomain := tlsConfigured && destination.MatchesDomainList(normHost, cfg.TLSInterception.PassthroughDomains)
	if tlsConfigured && p.CertCache == nil {
		block := decision.Block(TransportConnect, "tls_interception", blockreason.TLSHandshakeFailed, "TLS interception is enabled but no CA certificate cache is loaded")
		block.SetMeta("inspection_scope", "unavailable")
		block.SetMeta("payload_inspection", "unavailable")
		_ = p.emitDecision(connCtx, "connect_tls_unavailable", r.Method, scanURL, reqID, block, "blocked")
		blockreason.WriteJSONError(w, block.BlockInfo(reqID), http.StatusServiceUnavailable, "CONNECT blocked: TLS interception is enabled but unavailable")
		return
	}
	shouldIntercept := tlsConfigured && !passthroughDomain
	inspectionScope := "opaque_connect"
	inspectionAvailability := "unavailable"
	if shouldIntercept {
		inspectionScope = "tls_intercept"
		inspectionAvailability = "available_after_tls_handshake"
	} else if passthroughDomain {
		inspectionScope = "opaque_passthrough"
	}

	res, _ := p.scanner().ScanConnect(connCtx, scanURL)
	d := p.applyAdapter(connCtx, decision.FromScannerResult(res, scanURL, TransportConnect))
	d.SetMeta("inspection_scope", inspectionScope)
	d.SetMeta("payload_inspection", inspectionAvailability)
	if eErr := p.emitDecision(connCtx, "connect", r.Method, scanURL, reqID, d, evidenceOutcomeFor(d, false)); eErr != nil && d.Allowed {
		evBlock := decision.Block(TransportConnect, "evidence", blockreason.EvidenceFailure, eErr.Error())
		blockreason.WriteJSONError(w, evBlock.BlockInfo(reqID), http.StatusForbidden, "CONNECT blocked: durable evidence persistence failed")
		return
	}
	if !d.Allowed {
		blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusForbidden, "CONNECT blocked by Watchman security policy")
		return
	}

	snap, hasSnap := SnapshotFromResult(scanURL, res)
	var snapPtr *scanner.DialScanSnapshot
	if hasSnap {
		snapPtr = &snap
	}

	select {
	case p.tunnelSem <- struct{}{}:
		defer func() { <-p.tunnelSem }()
	default:
		blockreason.WriteJSONError(w, blockreason.New(blockreason.RateLimit, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("forward_proxy").WithRequestID(reqID), http.StatusServiceUnavailable, "tunnel capacity exceeded")
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.InternalError, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("forward_proxy"), http.StatusInternalServerError, "hijacking not supported")
		return
	}

	// Optional TLS MITM interception when enabled and domain not passed through.
	sessID, agentID, _ := extractRequestIdentities(r)
	if shouldIntercept {
		var closeTarget func()
		regID, regErr := p.registerTunnelCloseBounded(sessID, agentID, func() {
			if closeTarget != nil {
				closeTarget()
			}
		})
		if regErr != nil {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.RateLimit, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("forward_proxy").WithRequestID(reqID), http.StatusTooManyRequests, regErr.Error())
			return
		}
		defer p.unregisterTunnelClose(regID)
		clientConn, _, herr := hj.Hijack()
		if herr != nil {
			return
		}
		closeTarget = func() { _ = clientConn.Close() }
		defer clientConn.Close()
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\nX-Watchman-Inspection-Scope: tls_intercept\r\n\r\n"))
		p.interceptTLSTunnel(r.Context(), clientConn, host, port, snapPtr, reqID, sessID, agentID, r.RemoteAddr)
		return
	}

	var closeClient, closeUp func()
	regID, regErr := p.registerTunnelCloseBounded(sessID, agentID, func() {
		if closeClient != nil {
			closeClient()
		}
		if closeUp != nil {
			closeUp()
		}
	})
	if regErr != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.RateLimit, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("forward_proxy").WithRequestID(reqID), http.StatusTooManyRequests, regErr.Error())
		return
	}
	defer p.unregisterTunnelClose(regID)

	var upConn net.Conn
	var err error
	if strings.TrimSpace(cfg.ForwardProxy.EgressProxy) != "" {
		upConn, err = dialViaEgressProxy(r.Context(), p.scanner(), cfg.ForwardProxy, net.JoinHostPort(host, port), 10*time.Second, p.UpstreamCAs)
	} else {
		dialFn := SafeDialContext(p.scanner(), 10*time.Second, snapPtr)
		upConn, err = dialFn(r.Context(), "tcp", net.JoinHostPort(host, port))
	}
	if err != nil {
		var proxyErr *EgressProxyError
		if errors.As(err, &proxyErr) {
			_ = p.emitDecision(connCtx, "connect_egress_proxy_failed", r.Method, scanURL, reqID, decision.Block(TransportConnect, "egress_proxy", blockreason.EgressProxyFailed, proxyErr.Error()), "blocked")
			blockreason.WriteJSONError(w, blockreason.New(blockreason.EgressProxyFailed, blockreason.SeverityHigh, blockreason.RetryLater).WithLayer("egress_proxy").WithRequestID(reqID), http.StatusBadGateway, "upstream egress proxy tunnel failed")
			return
		}
		var dialBlock *DialBlockError
		if errors.As(err, &dialBlock) {
			_ = p.emitDecision(connCtx, "connect_dial_blocked", r.Method, scanURL, reqID, decision.Block(TransportConnect, "ssrf", dialBlock.Reason, dialBlock.Detail), "blocked")
			blockreason.WriteJSONError(w, blockreason.New(dialBlock.Reason, blockreason.SeverityCritical, blockreason.RetryNever).WithLayer("ssrf").WithRequestID(reqID), http.StatusForbidden, "CONNECT dial blocked: "+dialBlock.Detail)
			return
		}
		blockreason.WriteJSONError(w, blockreason.New(blockreason.ResponseIncomplete, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("forward_proxy").WithRequestID(reqID), http.StatusBadGateway, "upstream CONNECT dial failed")
		return
	}
	closeUp = func() { _ = upConn.Close() }
	defer upConn.Close()

	clientConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	closeClient = func() { _ = clientConn.Close() }
	defer clientConn.Close()
	_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 200 Connection Established\r\nX-Watchman-Inspection-Scope: %s\r\n\r\n", inspectionScope)
	_ = brw

	relayConn := net.Conn(clientConn)
	if cfg.ForwardProxy.SNIVerification == nil || *cfg.ForwardProxy.SNIVerification || cfg.ForwardProxy.SNIRequireTLS {
		if deadline := time.Now().Add(10 * time.Second); clientConn != nil {
			_ = clientConn.SetReadDeadline(deadline)
		}
		checked, sniErr := inspectConnectSNI(clientConn, host, cfg.ForwardProxy.SNIRequireTLS)
		_ = clientConn.SetReadDeadline(time.Time{})
		if sniErr != nil {
			_ = p.emitDecision(r.Context(), "connect_sni", r.Method, scanURL, reqID, decision.Block(TransportConnect, "sni", blockreason.SNIMismatch, sniErr.Error()), "blocked")
			return
		}
		relayConn = checked
	}

	relayBidirectional(relayConn, upConn,
		time.Duration(cfg.ForwardProxy.MaxTunnelSeconds)*time.Second,
		time.Duration(cfg.ForwardProxy.IdleTimeoutSeconds)*time.Second,
	)
}

func (p *Proxy) registerTunnelCloseBounded(sessionID, agentID string, fn func()) (uint64, error) {
	if p == nil || p.Conns == nil || fn == nil {
		return 0, nil
	}
	return p.Conns.RegisterBounded(sessionID, agentID, fn)
}

func (p *Proxy) unregisterTunnelClose(id uint64) {
	if p == nil || p.Conns == nil || id == 0 {
		return
	}
	p.Conns.Unregister(id)
}

func (p *Proxy) interceptTLSTunnel(ctx context.Context, clientConn net.Conn, targetHost, targetPort string, snap *scanner.DialScanSnapshot, reqID, tunnelSessID, tunnelAgentID, clientIP string) {
	cfg := p.effectiveConfig()
	if cfg.ForwardProxy.SNIVerification == nil || *cfg.ForwardProxy.SNIVerification {
		_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		checked, sniErr := inspectConnectSNI(clientConn, targetHost, true)
		_ = clientConn.SetReadDeadline(time.Time{})
		if sniErr != nil {
			_ = p.emitDecision(ctx, "intercept_sni", http.MethodConnect, targetHost, reqID, decision.Block(TransportConnect, "sni", blockreason.SNIMismatch, sniErr.Error()), "blocked")
			return
		}
		clientConn = checked
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certHost := targetHost
			if hello != nil && hello.ServerName != "" {
				if (cfg.ForwardProxy.SNIVerification == nil || *cfg.ForwardProxy.SNIVerification) &&
					normalizeSNIHost(hello.ServerName) != normalizeSNIHost(targetHost) {
					return nil, fmt.Errorf("SNI %q does not match CONNECT target %q", hello.ServerName, targetHost)
				}
				certHost = hello.ServerName
			}
			return p.CertCache.GetCertificate(certHost)
		},
	}

	tlsClient := tls.Server(clientConn, tlsCfg)
	hsCtx, hsCancel := context.WithTimeout(ctx, 10*time.Second)
	err := tlsClient.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		block := decision.Block(TransportConnect, "tls_handshake", blockreason.TLSHandshakeFailed, "TLS client handshake failed")
		block.SetMeta("inspection_scope", "tls_intercept")
		block.SetMeta("payload_inspection", "unavailable")
		_ = p.emitDecision(context.WithoutCancel(ctx), "tls_handshake_failed", http.MethodConnect, net.JoinHostPort(targetHost, targetPort), reqID, block, "blocked")
		return
	}
	defer tlsClient.Close()

	maxLifetime := time.Duration(cfg.ForwardProxy.MaxTunnelSeconds) * time.Second
	tunnelCtx := ctx
	if maxLifetime > 0 {
		var cancel context.CancelFunc
		tunnelCtx, cancel = context.WithTimeout(ctx, maxLifetime)
		defer cancel()
	}

	readHeaderTimeout := time.Duration(cfg.RuntimeLimits.ReadHeaderTimeoutSeconds) * time.Second
	if readHeaderTimeout <= 0 {
		readHeaderTimeout = 10 * time.Second
	}
	readTimeout := time.Duration(cfg.RuntimeLimits.ReadTimeoutSeconds) * time.Second
	if readTimeout <= 0 {
		readTimeout = 15 * time.Second
	}
	writeTimeout := time.Duration(cfg.RuntimeLimits.WriteTimeoutSeconds) * time.Second
	if writeTimeout <= 0 {
		writeTimeout = 30 * time.Second
	}
	idleTimeout := time.Duration(cfg.RuntimeLimits.IdleTimeoutSeconds) * time.Second
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}
	maxHeaderBytes := cfg.RuntimeLimits.MaxHeaderBytes
	if maxHeaderBytes <= 0 {
		maxHeaderBytes = 65536
	}

	ln := newSingleConnListener(tlsClient)
	defer ln.Close()

	srv := &http.Server{
		MaxHeaderBytes:    maxHeaderBytes,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		BaseContext:       func(_ net.Listener) context.Context { return tunnelCtx },
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				_ = ln.Close()
			}
		},
		Handler: http.HandlerFunc(func(iw http.ResponseWriter, ir *http.Request) {
			if verr := protocol.ValidateRequest(ir); verr != nil {
				blockreason.WriteJSONError(iw, blockreason.New(blockreason.BadRequest, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("protocol").WithRequestID(ir.Header.Get("X-Request-Id")), http.StatusBadRequest, "malformed or ambiguous HTTPS request rejected by Watchman")
				return
			}
			sessID, agentID, apvID := extractRequestIdentities(ir)
			if sessID == "" {
				sessID = tunnelSessID
			}
			if agentID == "" {
				agentID = tunnelAgentID
			}
			targetScheme := "https"
			u := &url.URL{
				Scheme:   targetScheme,
				Host:     net.JoinHostPort(targetHost, targetPort),
				Path:     ir.URL.Path,
				RawQuery: ir.URL.RawQuery,
			}
			if p.Engine != nil {
				td := p.Engine.AuthorizeTunnel(clientIP, sessID, agentID, TransportConnect, ir.Method, u.String())
				if !td.Allowed {
					_ = p.emitDecision(ir.Context(), "intercept_enforced", ir.Method, u.String(), reqID, td, evidenceOutcomeFor(td, false))
					blockreason.WriteJSONError(iw, td.BlockInfo(reqID), http.StatusForbidden, "HTTPS request denied by Watchman enforcement")
					return
				}
			}
			innerCtx := decision.WithActionContext(ir.Context(), decision.ActionContext{
				SessionID:  sessID,
				AgentID:    agentID,
				Transport:  TransportConnect,
				Action:     ir.Method,
				Target:     u.String(),
				ApprovalID: apvID,
				ClientIP:   clientIP,
			})
			ir = ir.WithContext(innerCtx)
			if isWebSocketUpgrade(ir) {
				wsURL := *u
				wsURL.Scheme = "wss"
				ir2 := ir.Clone(ir.Context())
				ir2.URL = &wsURL
				p.handleWebSocket(iw, ir2, "wss")
				return
			}
			// Re-run full URL + SSRF + DLP pipeline inside decrypted HTTPS request!
			scanRes := p.scanner().Scan(ir.Context(), u.String())
			urlDec := p.applyAdapter(ir.Context(), decision.FromScannerResult(scanRes, u.String(), TransportConnect))
			if eErr := p.emitDecision(ir.Context(), "intercept_url", ir.Method, u.String(), reqID, urlDec, evidenceOutcomeFor(urlDec, false)); eErr != nil && urlDec.Allowed {
				evBlock := decision.Block(TransportConnect, "evidence", blockreason.EvidenceFailure, eErr.Error())
				blockreason.WriteJSONError(iw, evBlock.BlockInfo(reqID), http.StatusForbidden, "HTTPS request blocked: durable evidence persistence failed")
				return
			}
			if !urlDec.Allowed {
				blockreason.WriteJSONError(iw, urlDec.BlockInfo(reqID), http.StatusForbidden, "HTTPS intercepted request blocked by Watchman")
				return
			}
			reqSnap := snap
			if s, ok := SnapshotFromResult(u.String(), scanRes); ok {
				reqSnap = &s
			}
			maxResp := cfg.TLSInterception.MaxResponseBytes
			p.forwardHTTPRequest(iw, ir, u, targetHost, reqSnap, maxResp, TransportConnect)
		}),
	}
	defer srv.Close()
	_ = srv.Serve(ln)
}

func (p *Proxy) handleForwardHTTP(w http.ResponseWriter, r *http.Request) {
	releaseHTTP, ok := p.acquireHTTPSem(w, r, TransportForward)
	if !ok {
		return
	}
	defer releaseHTTP()
	cfg := p.effectiveConfig()
	reqID := r.Header.Get("X-Request-Id")
	if !cfg.ForwardProxy.Enabled {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryNever).WithLayer("forward_proxy").WithRequestID(reqID), http.StatusForbidden, "forward_proxy is disabled")
		return
	}
	targetURL := r.URL.String()
	fwdCtx := withProxyActionContext(r.Context(), r, TransportForward, targetURL, nil)
	r = r.WithContext(fwdCtx)
	res := p.scanner().Scan(fwdCtx, targetURL)
	d := p.applyAdapter(fwdCtx, decision.FromScannerResult(res, targetURL, TransportForward))
	if eErr := p.emitDecision(fwdCtx, "forward_url", r.Method, targetURL, reqID, d, evidenceOutcomeFor(d, false)); eErr != nil && d.Allowed {
		evBlock := decision.Block(TransportForward, "evidence", blockreason.EvidenceFailure, eErr.Error())
		blockreason.WriteJSONError(w, evBlock.BlockInfo(reqID), http.StatusForbidden, "request blocked: durable evidence persistence failed")
		return
	}
	if !d.Allowed {
		blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusForbidden, "request blocked by Watchman security policy")
		return
	}
	snap, hasSnap := SnapshotFromResult(targetURL, res)
	var snapPtr *scanner.DialScanSnapshot
	if hasSnap {
		snapPtr = &snap
	}
	maxResp := cfg.ResponseScanning.MaxScanBytes
	p.forwardHTTPRequest(w, r, r.URL, r.URL.Hostname(), snapPtr, maxResp, TransportForward)
}

func (p *Proxy) forwardHTTPRequest(
	w http.ResponseWriter,
	r *http.Request,
	targetURL *url.URL,
	host string,
	snap *scanner.DialScanSnapshot,
	maxRespBytes int64,
	transportName string,
) {
	reqID := r.Header.Get("X-Request-Id")
	dec, forwardBody, err := p.InspectHTTPRequest(r.Context(), r, host, transportName)
	if eErr := p.emitDecision(r.Context(), "http_request", r.Method, targetURL.String(), reqID, dec, evidenceOutcomeFor(dec, false)); eErr != nil && dec.Allowed {
		evBlock := decision.Block(transportName, "evidence", blockreason.EvidenceFailure, eErr.Error())
		blockreason.WriteJSONError(w, evBlock.BlockInfo(reqID), http.StatusForbidden, "request blocked: durable evidence persistence failed")
		return
	}
	if err != nil || !dec.Allowed {
		if dec.Allowed {
			dec = decision.Block(transportName, "request_body", blockreason.BadRequest, "failed inspecting HTTP request")
		}
		blockreason.WriteJSONError(w, dec.BlockInfo(reqID), http.StatusForbidden, "request blocked by Watchman security policy")
		return
	}

	cfg := p.effectiveConfig()
	respHeaderTimeout := time.Duration(cfg.FetchProxy.TimeoutSeconds) * time.Second
	if respHeaderTimeout <= 0 {
		respHeaderTimeout = 30 * time.Second
	}
	var tr *http.Transport
	usingEgressProxy := strings.TrimSpace(cfg.ForwardProxy.EgressProxy) != ""
	if usingEgressProxy {
		proxyURL, perr := ParseEgressProxy(cfg.ForwardProxy.EgressProxy)
		if perr != nil || proxyURL == nil {
			_ = p.emitDecision(r.Context(), "http_egress_proxy_invalid", r.Method, targetURL.String(), reqID, decision.Block(transportName, "egress_proxy", blockreason.EgressProxyFailed, "invalid egress_proxy configuration"), "blocked")
			blockreason.WriteJSONError(w, blockreason.New(blockreason.EgressProxyFailed, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("egress_proxy").WithRequestID(reqID), http.StatusBadGateway, "invalid egress_proxy configuration")
			return
		}
		sc := p.scanner()
		allowPrivate := cfg.ForwardProxy.EgressProxyAllowPrivate
		parentCAs := p.UpstreamCAs
		tr = p.newBoundedTransport(func(dCtx context.Context, _, _ string) (net.Conn, error) {
			return dialEgressProxySocket(dCtx, sc, proxyURL, allowPrivate, 10*time.Second, parentCAs)
		}, respHeaderTimeout)
		tr.Proxy = http.ProxyURL(proxyURL)
	} else {
		tr = p.newBoundedTransport(SafeDialContext(p.scanner(), 10*time.Second, snap), respHeaderTimeout)
	}
	defer tr.CloseIdleConnections()
	if strings.EqualFold(targetURL.Scheme, "https") {
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
			RootCAs:    p.UpstreamCAs,
		}
	}

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var bodyReader io.Reader
	if len(forwardBody) > 0 {
		bodyReader = bytes.NewReader(forwardBody)
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bodyReader)
	if err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryModified).WithLayer("forward_proxy"), http.StatusBadRequest, "failed creating upstream request")
		return
	}
	copyProxyHeaders(upReq.Header, r.Header)
	responseencoding.RequestIdentity(upReq.Header)
	attachMediationHeader(cfg, upReq.Header, r.Method, string(dec.Verdict), r.Header.Get(config.WatchmanAgentHeader), reqID, 0)
	if bodyReader != nil {
		upReq.ContentLength = int64(len(forwardBody))
	}
	if dec.Metadata[bodyRewrittenMeta] == "true" {
		// The inspected body was decoded and rewritten (redaction); the upstream
		// body is no longer in the original Content-Encoding and length must be
		// recomputed so upstream and Watchman interpret identical bytes.
		upReq.Header.Del("Content-Encoding")
	}

	resp, err := client.Do(upReq)
	if err != nil {
		if usingEgressProxy {
			_ = p.emitDecision(r.Context(), "http_egress_proxy_failed", r.Method, targetURL.String(), reqID, decision.Block(transportName, "egress_proxy", blockreason.EgressProxyFailed, "egress_proxy request failed with no direct fallback"), "blocked")
			blockreason.WriteJSONError(w, blockreason.New(blockreason.EgressProxyFailed, blockreason.SeverityHigh, blockreason.RetryLater).WithLayer("egress_proxy").WithRequestID(reqID), http.StatusBadGateway, "upstream egress proxy request failed")
			return
		}
		var dialBlock *DialBlockError
		if errors.As(err, &dialBlock) {
			_ = p.emitDecision(r.Context(), "http_dial_blocked", r.Method, targetURL.String(), reqID, decision.Block(transportName, "ssrf", dialBlock.Reason, dialBlock.Detail), "blocked")
			blockreason.WriteJSONError(w, blockreason.New(dialBlock.Reason, blockreason.SeverityCritical, blockreason.RetryNever).WithLayer("ssrf").WithRequestID(reqID), http.StatusForbidden, "dial blocked: "+string(dialBlock.Reason))
			return
		}
		if isTLSCertValidationError(err) {
			block := decision.Block(transportName, "tls_upstream", blockreason.TLSValidationFailed, "upstream TLS certificate validation failed")
			block.SetMeta("inspection_scope", "tls_intercept")
			block.SetMeta("payload_inspection", "unavailable")
			_ = p.emitDecision(r.Context(), "https_upstream_tls_failed", r.Method, targetURL.String(), reqID, block, "blocked")
			blockreason.WriteJSONError(w, block.BlockInfo(reqID), http.StatusBadGateway, "upstream TLS certificate validation failed")
			return
		}
		blockreason.WriteJSONError(w, blockreason.New(blockreason.ResponseIncomplete, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("forward_proxy"), http.StatusBadGateway, "upstream HTTP error: "+redact.SanitizeLogString(err.Error()))
		return
	}
	defer resp.Body.Close()
	if verr := protocol.ValidateResponse(resp); verr != nil {
		d := p.applyAdapter(r.Context(), decision.Block(transportName, "http_protocol", blockreason.BadRequest, "malformed or ambiguous upstream HTTP response"))
		_ = p.emitDecision(r.Context(), "http_response", r.Method, targetURL.String(), reqID, d, "blocked")
		blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusBadGateway, "upstream HTTP response rejected by Watchman protocol validation")
		return
	}

	// Redirects are returned to the client rather than followed, but the
	// Location target is still authorized before the redirect response is
	// released. A blocked target must not escape to a client as a usable
	// redirect, and the hop decision is evidenced.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
			if rd, ok := p.inspectRedirectLocation(r.Context(), r, targetURL, loc, reqID, transportName); !ok {
				blockreason.WriteJSONError(w, rd.BlockInfo(reqID), http.StatusForbidden, "redirect blocked by Watchman security policy")
				return
			}
		}
	}

	cfgStream := p.effectiveConfig().StreamingInspection
	if isSSEContentType(resp.Header.Get("Content-Type")) && p.scanner() != nil && cfgStream.Enabled != nil && *cfgStream.Enabled {
		p.streamHTTPResponseSSE(w, r, resp, host, targetURL.String(), reqID, transportName, maxRespBytes)
		return
	}

	respDec, outBody, outCT, rerr := p.InspectHTTPResponse(r.Context(), resp, host, maxRespBytes, transportName)
	if eErr := p.emitDecision(r.Context(), "http_response", r.Method, targetURL.String(), reqID, respDec, evidenceOutcomeFor(respDec, true)); eErr != nil && respDec.Allowed {
		evBlock := decision.Block(transportName, "evidence", blockreason.EvidenceFailure, eErr.Error())
		blockreason.WriteJSONError(w, evBlock.BlockInfo(reqID), http.StatusForbidden, "response blocked: durable evidence persistence failed")
		return
	}
	if rerr != nil || !respDec.Allowed {
		if respDec.Allowed {
			respDec = decision.Block(transportName, "response", blockreason.ResponseIncomplete, "upstream response inspection failed")
		}
		blockreason.WriteJSONError(w, respDec.BlockInfo(reqID), http.StatusForbidden, "response blocked by Watchman security policy")
		return
	}

	for k, vs := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "content-encoding" || lk == "transfer-encoding" || lk == "connection" || lk == "keep-alive" || lk == "upgrade" || lk == "trailer" || strings.HasPrefix(lk, "proxy-") {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if outCT != "" {
		w.Header().Set("Content-Type", outCT)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(outBody)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(outBody)
}

// inspectRedirectLocation validates and scans a returned (not followed)
// redirect Location target against the same destination policy as a normal
// request. It never dials the target; the next client request must re-enter
// Watchman for full request/response inspection.
func (p *Proxy) inspectRedirectLocation(ctx context.Context, r *http.Request, base *url.URL, rawLocation, reqID, transportName string) (decision.Decision, bool) {
	if base == nil {
		block := decision.Block(transportName, "redirect", blockreason.BadRequest, "redirect response has no base URL")
		_ = p.emitDecision(ctx, "http_redirect", r.Method, rawLocation, reqID, block, "blocked")
		return block, false
	}
	ref, err := url.Parse(rawLocation)
	if err != nil {
		block := decision.Block(transportName, "redirect", blockreason.BadRequest, "invalid redirect Location target")
		_ = p.emitDecision(ctx, "http_redirect", r.Method, redact.URL(rawLocation), reqID, block, "blocked")
		return block, false
	}
	resolved := base.ResolveReference(ref)
	if err := validateRedirectURL(resolved, base); err != nil {
		block := decision.Block(transportName, "redirect", blockreason.BadRequest, err.Error())
		_ = p.emitDecision(ctx, "http_redirect", r.Method, redact.URL(resolved.String()), reqID, block, "blocked")
		return block, false
	}
	nextURL := resolved.String()
	if p.scanner() == nil {
		block := decision.Block(transportName, "redirect", blockreason.InternalError, "redirect scanner unavailable")
		_ = p.emitDecision(ctx, "http_redirect", r.Method, nextURL, reqID, block, "blocked")
		return block, false
	}
	scanCtx := withProxyActionContext(ctx, r, transportName, nextURL, nil)
	res := p.scanner().Scan(scanCtx, nextURL)
	rd := p.applyAdapter(scanCtx, decision.FromScannerResult(res, nextURL, transportName))
	if eErr := p.emitDecision(scanCtx, "http_redirect", r.Method, nextURL, reqID, rd, evidenceOutcomeFor(rd, false)); eErr != nil && rd.Allowed {
		evBlock := decision.Block(transportName, "evidence", blockreason.EvidenceFailure, eErr.Error())
		return evBlock, false
	}
	return rd, rd.Allowed
}

func isTLSCertValidationError(err error) bool {
	if err == nil {
		return false
	}
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &invalid)
}

func copyProxyHeaders(dst, src http.Header) {
	for k, vs := range src {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "proxy-") {
			continue
		}
		switch lk {
		case "connection", "keep-alive", "te", "trailer", "trailers", "transfer-encoding", "upgrade", "accept-encoding", "content-length", "host", "expect":
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func relayBidirectional(a, b net.Conn, maxLifetime, idleTimeout time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if maxLifetime > 0 {
		var ltCancel context.CancelFunc
		ctx, ltCancel = context.WithTimeout(ctx, maxLifetime)
		defer ltCancel()
	}

	go func() {
		<-ctx.Done()
		_ = a.Close()
		_ = b.Close()
	}()

	var wg sync.WaitGroup
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 32*1024)
		for {
			if idleTimeout > 0 {
				_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			n, err := src.Read(buf)
			if n > 0 {
				if idleTimeout > 0 {
					_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	wg.Add(2)
	go pipe(b, a)
	go pipe(a, b)
	wg.Wait()
}

// singleConnListener turns one hijacked TLS net.Conn into a net.Listener for http.Server.
type singleConnListener struct {
	mu     sync.Mutex
	conn   net.Conn
	served bool
	closed chan struct{}
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{conn: conn, closed: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.served {
		l.served = true
		c := l.conn
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()
	<-l.closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.mu.Lock()
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	l.mu.Unlock()
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	if l.conn != nil {
		return l.conn.LocalAddr()
	}
	return &net.TCPAddr{}
}
