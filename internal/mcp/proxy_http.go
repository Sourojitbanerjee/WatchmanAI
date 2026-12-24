// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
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
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/httpstream"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/jsonrpc"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/transport"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/protocol"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/responseencoding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

const (
	headerSessionID     = "Mcp-Session-Id"
	headerWatchmanToken = "X-Watchman-Session-Token"
	headerProtocolVer   = "Mcp-Protocol-Version"
	headerApprovalID    = "X-Watchman-Approval-ID"
	defaultHTTPTimeout  = 30 * time.Second
)

// HTTPOptions configures HTTP MCP listener and bridge behavior.
type HTTPOptions struct {
	UpstreamURL      string
	UpstreamHeaders  http.Header
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
	MaxBodyBytes     int64
	RequestTimeout   time.Duration
	AllowedOrigins   []string
	AllowedHosts     []string
	RequireAuthToken string
	ConnRegistry     *killswitch.ConnRegistry
}

// RunHTTPBridge exposes stdio clientIn/clientOut over an upstream Streamable HTTP / SSE MCP server.
func RunHTTPBridge(
	ctx context.Context,
	clientIn io.Reader,
	clientOut io.Writer,
	logW io.Writer,
	httpOpts HTTPOptions,
	proxyOpts ProxyOptions,
) error {
	if proxyOpts.Inspector == nil {
		return errors.New("mcp: Inspector is required")
	}
	proxyOpts.Inspector.EnsureTarget(httpOpts.UpstreamURL)
	if logW == nil {
		logW = io.Discard
	}
	sess, err := resolveProxySession(proxyOpts)
	if err != nil {
		return err
	}
	if proxyOpts.AgentID != "" {
		_ = sess.BindAgent(proxyOpts.AgentID)
	}
	client := transport.NewHTTPClientWithDialer(httpOpts.UpstreamURL, httpOpts.UpstreamHeaders, httpOpts.DialContext)
	bridgeCtx, bridgeCancel := context.WithCancel(ctx)
	defer bridgeCancel()
	if proxyOpts.ConnRegistry != nil {
		regID := proxyOpts.ConnRegistry.Register(sess.ID(), proxyOpts.AgentID, bridgeCancel)
		defer proxyOpts.ConnRegistry.Unregister(regID)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = client.CloseSession(closeCtx)
		cancel()
		if proxyOpts.Sessions != nil && sess != nil {
			proxyOpts.Sessions.Delete(sess.ID())
		}
		if proxyOpts.Inspector != nil && proxyOpts.Inspector.chains() != nil && sess != nil {
			proxyOpts.Inspector.chains().DeleteSession(sess.ID())
		}
	}()

	maxBytes := proxyOpts.MaxMessageBytes
	if maxBytes <= 0 {
		maxBytes = transport.MaxLineSize
	}
	in := transport.NewStdioReaderWithLimit(clientIn, maxBytes)
	out := newSyncWriter(transport.NewStdioWriter(clientOut))
	tracker := NewRequestTracker()

	for {
		if bridgeCtx.Err() != nil {
			return bridgeCtx.Err()
		}
		msg, err := in.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		dec, forwardMsg, metas := proxyOpts.Inspector.InspectRequest(ctx, sess, msg, "mcp_http_bridge")
		if !dec.Allowed {
			writeBlockedJSONRPCReplies(out, metas, dec)
			if len(metas) == 0 {
				_ = out.WriteMessage(jsonrpc.BuildErrorResponse(recoverTopID(msg), jsonrpc.CodePolicyBlocked, dec.Summary))
			}
			continue
		}

		for _, m := range metas {
			tracker.Track(m)
		}

		reqCtx := bridgeCtx
		var reqCancel context.CancelFunc
		timeout := httpOpts.RequestTimeout
		if timeout == 0 && proxyOpts.ResponseTimeout > 0 {
			timeout = proxyOpts.ResponseTimeout
		}
		if timeout > 0 {
			reqCtx, reqCancel = context.WithTimeout(bridgeCtx, timeout)
		}
		respReader, sendErr := client.SendMessage(reqCtx, forwardMsg)
		if sendErr != nil {
			if reqCancel != nil {
				reqCancel()
			}
			_, _ = fmt.Fprintf(logW, "watchman mcp http bridge error: %s\n", redact.SanitizeLogString(sendErr.Error()))
			for _, m := range metas {
				if len(m.ID) > 0 && string(m.ID) != jsonrpc.Null {
					_ = out.WriteMessage(jsonrpc.BuildErrorResponse(m.ID, jsonrpc.CodeInternalError, "upstream MCP HTTP request failed"))
				}
			}
			continue
		}

		isSSE := transport.IsSSEStreamReader(respReader)
		var sseWindow *httpstream.RollingWindow
		if isSSE {
			windowBytes := config.Defaults().StreamingInspection.WindowBytes
			if ins := proxyOpts.Inspector; ins != nil {
				if cfg := ins.effectiveConfig(); cfg != nil && cfg.StreamingInspection.WindowBytes > 0 {
					windowBytes = cfg.StreamingInspection.WindowBytes
				}
			}
			if windowBytes <= 0 {
				windowBytes = 512
			}
			sseWindow = httpstream.NewRollingWindow(windowBytes)
		}
		streamEventsForwarded := 0
		for {
			respMsg, rerr := respReader.ReadMessage()
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					_, _ = fmt.Fprintf(logW, "watchman mcp http stream error: %s\n", redact.SanitizeLogString(rerr.Error()))
					for _, p := range tracker.DrainPending() {
						_ = out.WriteMessage(jsonrpc.BuildErrorResponse(p.ID, jsonrpc.CodeInternalError, "incomplete upstream MCP HTTP response"))
					}
				}
				break
			}
			// Cross-event SSE inspection must run before per-event inspection or
			// forwarding. A payload split across adjacent events is blocked
			// before the tail event reaches the stdio client.
			if isSSE && sseWindow != nil {
				combined := string(sseWindow.Add(sseInspectionText(respMsg)))
				if crossDec, checked := inspectBridgeSSECrossEvent(bridgeCtx, proxyOpts.Inspector, sess, combined); checked {
					crossDec.SetMeta("partial_forwarded", strconv.FormatBool(streamEventsForwarded > 0))
					if eErr := proxyOpts.Inspector.recordDecisionEvidence(bridgeCtx, "mcp_bridge_sse_cross_event", "SSE", proxyOpts.Inspector.Target, "", "", crossDec, mcpEvidenceOutcome(crossDec, crossDec.Allowed)); eErr != nil && crossDec.Allowed {
						crossDec = decision.Block("mcp_http_bridge", "evidence", blockreason.EvidenceFailure, eErr.Error())
					}
					if !crossDec.Allowed {
						id := recoverTopID(respMsg)
						if len(id) > 0 && string(id) != jsonrpc.Null {
							_, _, _ = tracker.Consume(id)
						}
						_ = out.WriteMessage(jsonrpc.BuildErrorResponse(id, jsonrpc.CodePolicyBlocked, "watchman blocked MCP bridge SSE event across stream boundary: "+string(crossDec.ReasonCode)))
						break
					}
				}
			}
			rDec, cleanResp := proxyOpts.Inspector.InspectResponse(bridgeCtx, sess, respMsg, tracker, "mcp_http_bridge")
			if !rDec.Allowed {
				id := recoverTopID(respMsg)
				if len(id) > 0 && string(id) != jsonrpc.Null {
					_ = out.WriteMessage(jsonrpc.BuildErrorResponse(id, jsonrpc.CodePolicyBlocked, "watchman blocked MCP HTTP response: "+string(rDec.ReasonCode)))
				}
				break
			}
			if werr := out.WriteMessage(cleanResp); werr != nil {
				_, _ = fmt.Fprintf(logW, "watchman mcp http output error: %s\n", redact.SanitizeLogString(werr.Error()))
				break
			}
			streamEventsForwarded++
		}
		if c, ok := respReader.(io.Closer); ok {
			_ = c.Close()
		}
		if reqCancel != nil {
			reqCancel()
		}
	}
}

// inspectBridgeSSECrossEvent scans the rolling overlap plus the current SSE
// event using the same response prompt-injection and inbound DLP policy as the
// HTTP listener and proxy SSE paths. It returns (_, false) when no stage found
// anything.
func inspectBridgeSSECrossEvent(ctx context.Context, ins *Inspector, sess *session.State, combined string) (decision.Decision, bool) {
	if ins == nil || ins.Scanner == nil || strings.TrimSpace(combined) == "" {
		return decision.Decision{}, false
	}
	cfg := ins.effectiveConfig()
	action := cfg.StreamingInspection.Action
	if action == "" {
		action = cfg.ResponseScanning.Action
	}
	if action == "" {
		action = config.ActionWarn
	}
	// Streaming strip cannot safely rewrite content that spans events; fail
	// closed as block, matching proxy.sse.stream and mcp.http.listener.sse.
	if action == config.ActionStrip {
		action = config.ActionBlock
	}
	host := ins.targetHost()
	var stages []decision.Decision
	respRes := ins.Scanner.ScanResponseWithSuppress(ctx, combined, host, cfg.Suppress)
	if !respRes.Clean || respRes.InspectionIncomplete || len(respRes.WarnedMatches) > 0 {
		stages = append(stages, decision.FromResponseScan(respRes, action, "mcp:"+ins.Target, "mcp_http_bridge"))
	}
	dlpRes := ins.Scanner.ScanTextForDLP(ctx, combined, scanner.WithInbound(), scanner.WithHost(host))
	if !dlpRes.Clean || dlpRes.InspectionIncomplete {
		stages = append(stages, decision.FromTextDLP(dlpRes, "mcp_bridge_sse_dlp", "mcp:"+ins.Target, "mcp_http_bridge", action))
	}
	if len(stages) == 0 {
		return decision.Decision{}, false
	}
	dec := ins.applyAdapter(ctx, decision.Combine(stages...))
	if sess != nil {
		dec.SessionID = sess.ID()
	}
	return dec, true
}

// HTTPHandler implements Watchman's Streamable HTTP MCP mediation proxy
// (HTTP Client -> Watchman -> Upstream HTTP MCP Server).
type HTTPHandler struct {
	upstreamURL  *url.URL
	upstreamRaw  string
	extraHeaders http.Header
	httpClient   *http.Client
	inspector    *Inspector
	sessions     *session.Store
	maxBodyBytes int64
	timeout      time.Duration
	authToken    string
	origins      map[string]struct{}
	allowedHosts map[string]struct{}
	conns        *killswitch.ConnRegistry

	upstreamMu      sync.RWMutex
	upstreamSessMap map[string]string // watchman sessionID -> upstream Mcp-Session-Id
}

// NewHTTPHandler constructs an http.Handler mediating MCP POST JSON/SSE, GET SSE, and DELETE session traffic.
func NewHTTPHandler(httpOpts HTTPOptions, inspector *Inspector, sessStore *session.Store) (*HTTPHandler, error) {
	if inspector == nil {
		return nil, errors.New("mcp http handler: inspector required")
	}
	u, err := url.Parse(strings.TrimSpace(httpOpts.UpstreamURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream MCP HTTP URL %q", redact.URL(httpOpts.UpstreamURL))
	}
	if sessStore == nil {
		maxS := 256
		if cfg := inspector.effectiveConfig(); cfg != nil && cfg.MCPSessionBinding.MaxSessions > 0 {
			maxS = cfg.MCPSessionBinding.MaxSessions
		}
		sessStore = session.NewStore(session.StoreOptions{MaxSessions: maxS})
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableCompression = true
	tr.Proxy = nil
	if httpOpts.DialContext != nil {
		tr.DialContext = httpOpts.DialContext
	} else {
		tr.DialContext = transport.DefaultSafeDialContext()
	}
	timeout := httpOpts.RequestTimeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	maxBody := httpOpts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = int64(transport.MaxLineSize)
	}
	var originSet map[string]struct{}
	if len(httpOpts.AllowedOrigins) > 0 {
		originSet = make(map[string]struct{}, len(httpOpts.AllowedOrigins))
		for _, o := range httpOpts.AllowedOrigins {
			originSet[strings.TrimSpace(strings.ToLower(o))] = struct{}{}
		}
	}

	allowedHosts := map[string]struct{}{"localhost": {}}
	for _, host := range httpOpts.AllowedHosts {
		if norm := normalizeAllowedHost(host); norm != "" {
			allowedHosts[norm] = struct{}{}
		}
	}
	inspector.EnsureTarget(httpOpts.UpstreamURL)

	return &HTTPHandler{
		upstreamURL:     u,
		upstreamRaw:     httpOpts.UpstreamURL,
		extraHeaders:    httpOpts.UpstreamHeaders.Clone(),
		httpClient:      &http.Client{Transport: tr, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
		inspector:       inspector,
		sessions:        sessStore,
		maxBodyBytes:    maxBody,
		timeout:         timeout,
		authToken:       httpOpts.RequireAuthToken,
		origins:         originSet,
		allowedHosts:    allowedHosts,
		conns:           httpOpts.ConnRegistry,
		upstreamSessMap: make(map[string]string),
	}, nil
}

func normalizeAllowedHost(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// hostAllowed reports whether a request Host is safe for this listener.
// IP literals and localhost are allowed; other hostnames must be explicitly listed.
func (h *HTTPHandler) hostAllowed(hostport string) bool {
	host := normalizeAllowedHost(hostport)
	if host == "" {
		return false
	}
	if host == "localhost" || net.ParseIP(host) != nil {
		return true
	}
	if h == nil || h.allowedHosts == nil {
		return false
	}
	_, ok := h.allowedHosts[host]
	return ok
}

func sameOriginHost(origin, requestHost string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(u.Host, "."), strings.TrimSuffix(strings.TrimSpace(requestHost), "."))
}

func extractBearerToken(header string) string {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

func constantTimeTokenEqual(got, want string) bool {
	gotDigest := sha256.Sum256([]byte(got))
	wantDigest := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotDigest[:], wantDigest[:]) == 1
}

// ServeHTTP handles incoming MCP HTTP requests safely without logging raw credentials.
func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := r.Header.Get("X-Request-Id")
	if err := protocol.ValidateRequest(r); err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http_protocol").WithRequestID(reqID), http.StatusBadRequest, "malformed or ambiguous MCP HTTP request rejected by Watchman")
		return
	}
	if !h.hostAllowed(r.Host) {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusForbidden, "request Host header is not allowed")
		return
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		allowed := false
		if len(h.origins) > 0 {
			_, allowed = h.origins[strings.ToLower(origin)]
		} else {
			allowed = sameOriginHost(origin, r.Host)
		}
		if !allowed {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusForbidden, "origin not allowed")
			return
		}
	}
	if h.authToken != "" {
		got := extractBearerToken(r.Header.Get("Authorization"))
		if !constantTimeTokenEqual(got, h.authToken) {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.MCPSessionBinding, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusUnauthorized, "missing or invalid MCP listener authorization")
			return
		}
	}

	// Reject ambiguous repeated session headers.
	if len(r.Header.Values(headerSessionID)) > 1 {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusBadRequest, "duplicate Mcp-Session-Id header")
		return
	}

	// Inspect headers for credential exfiltration / injection without logging raw token values.
	if dec := h.inspectHeaders(r.Context(), r.Header); !dec.Allowed {
		_ = h.emitDecision(r.Context(), "mcp_http_header_blocked", r.Method, "", reqID, dec, "blocked")
		blockreason.WriteJSONError(w, dec.BlockInfo(reqID), http.StatusForbidden, "request headers blocked by watchman security policy")
		return
	}

	// Enforce Phase 4 KillSwitch & Containment uniformly across all MCP HTTP verbs.
	sessID := strings.TrimSpace(r.Header.Get(headerSessionID))
	if sessID == "" {
		sessID = strings.TrimSpace(r.Header.Get(headerWatchmanToken))
	}
	agentID := strings.TrimSpace(r.Header.Get(config.WatchmanAgentHeader))
	approvalID := strings.TrimSpace(r.Header.Get(headerApprovalID))
	if agentID == "" && sessID != "" {
		if s, ok := h.sessions.Get(sessID); ok {
			agentID = s.AgentID()
		}
	}
	enforcedCtx := decision.WithActionContext(r.Context(), decision.ActionContext{
		SessionID:  sessID,
		AgentID:    agentID,
		Transport:  "mcp_http",
		Action:     "http:" + r.Method,
		Target:     h.upstreamRaw,
		ApprovalID: approvalID,
		ClientIP:   r.RemoteAddr,
	})
	r = r.WithContext(enforcedCtx)
	if h.inspector != nil && h.inspector.enforcementAdapter() != nil {
		preDec, err := h.inspector.enforcementAdapter().Apply(enforcedCtx, decision.Allow("mcp_http", "mcp_http"))
		if err != nil {
			preDec = decision.Block("mcp_http", "mcp_http", blockreason.InternalError, err.Error())
		}
		if !preDec.Allowed {
			_ = h.emitDecision(enforcedCtx, "mcp_http_enforced", r.Method, "", reqID, preDec, mcpEvidenceOutcome(preDec, false))
			blockreason.WriteJSONError(w, preDec.BlockInfo(reqID), http.StatusForbidden, "MCP HTTP request denied by Watchman enforcement")
			return
		}
	}

	switch r.Method {
	case http.MethodDelete:
		h.handleDelete(w, r)
	case http.MethodGet:
		h.handleGetSSE(w, r, reqID)
	case http.MethodPost:
		h.handlePost(w, r, reqID)
	default:
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityLow, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusMethodNotAllowed, "unsupported HTTP method for MCP")
	}
}

func (h *HTTPHandler) inspectHeaders(ctx context.Context, hdr http.Header) decision.Decision {
	cfg := h.inspector.effectiveConfig()
	if h.inspector.Scanner == nil || !cfg.RequestBodyScanning.ScanHeaders {
		return decision.Allow("mcp_http", "mcp_http_headers")
	}
	var vals []string
	for name, vs := range hdr {
		if cfg.RequestBodyScanning.HeaderMode != config.HeaderModeAll {
			// Skip standard transport framing headers, check sensitive/custom headers.
			if strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "Accept") || strings.EqualFold(name, "Host") {
				continue
			}
		}
		for _, v := range vs {
			if v != "" {
				vals = append(vals, v)
			}
		}
	}
	if len(vals) == 0 {
		return decision.Allow("mcp_http", "mcp_http_headers")
	}
	joined := strings.Join(vals, "\n")
	dlp := h.inspector.Scanner.ScanTextForDLP(ctx, joined)
	if !dlp.Clean || dlp.InspectionIncomplete {
		return decision.FromTextDLP(dlp, "mcp_http_headers", "mcp_http:headers", "mcp_http", cfg.RequestBodyScanning.Action)
	}
	return decision.Allow("mcp_http", "mcp_http_headers")
}

func (h *HTTPHandler) handlePost(w http.ResponseWriter, r *http.Request, reqID string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, h.maxBodyBytes+1))
	if err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryModified).WithLayer("mcp_http").WithRequestID(reqID), http.StatusBadRequest, "failed reading MCP request body")
		return
	}
	if int64(len(body)) > h.maxBodyBytes {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.RequestBodyInspectionLimit, blockreason.SeverityHigh, blockreason.RetryModified).WithLayer("mcp_http").WithRequestID(reqID), http.StatusRequestEntityTooLarge, "MCP HTTP body exceeds limit")
		return
	}

	if r.Header.Get("Content-Encoding") != "" && !strings.EqualFold(r.Header.Get("Content-Encoding"), "identity") {
		decoded, decErr := responseencoding.DecodeRequestBody(r.Header.Values("Content-Encoding"), body, h.maxBodyBytes)
		if decErr != nil {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.UnsupportedEncoding, blockreason.SeverityHigh, blockreason.RetryModified).WithLayer("mcp_http").WithRequestID(reqID), http.StatusUnsupportedMediaType, "unsupported or invalid Content-Encoding")
			return
		}
		body = decoded
	}

	sessID := strings.TrimSpace(r.Header.Get(headerSessionID))
	if sessID == "" {
		sessID = strings.TrimSpace(r.Header.Get(headerWatchmanToken))
	}
	if sessID == "" {
		gen, genErr := session.NewOpaqueID()
		if genErr != nil {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.InternalError, blockreason.SeverityHigh, blockreason.RetryLater).WithLayer("mcp_http"), http.StatusInternalServerError, "failed allocating session")
			return
		}
		sessID = gen
	}
	sess, err := h.sessions.GetOrCreate(sessID)
	if err != nil {
		code := http.StatusForbidden
		if errors.Is(err, session.ErrCapacity) {
			code = http.StatusServiceUnavailable
		}
		blockreason.WriteJSONError(w, blockreason.New(blockreason.MCPSessionBinding, blockreason.SeverityHigh, blockreason.RetryLater).WithLayer("mcp_http").WithRequestID(reqID), code, err.Error())
		return
	}
	if agentID := strings.TrimSpace(r.Header.Get(config.WatchmanAgentHeader)); agentID != "" {
		if berr := sess.BindAgent(agentID); berr != nil {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.MCPSessionBinding, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusForbidden, "session bound to a different agent identity")
			return
		}
	}
	if ac, ok := decision.ActionContextFrom(r.Context()); ok {
		ac.SessionID = sess.ID()
		if ac.AgentID == "" {
			ac.AgentID = sess.AgentID()
		}
		r = r.WithContext(decision.WithActionContext(r.Context(), ac))
	}

	dec, forwardBody, metas := h.inspector.InspectRequest(r.Context(), sess, body, "mcp_http")
	if !dec.Allowed {
		if apvID := dec.Metadata[decision.MetaApprovalID]; apvID != "" {
			w.Header().Set(headerApprovalID, apvID)
		}
		blockreason.WriteJSONError(w, dec.BlockInfo(reqID), http.StatusForbidden, "MCP request blocked by Watchman security policy")
		return
	}

	reqIDs := make([]json.RawMessage, 0, len(metas))
	tracker := NewStrictRequestTracker()
	for _, m := range metas {
		tracker.Track(m)
		if len(m.ID) > 0 {
			reqIDs = append(reqIDs, m.ID)
		}
	}
	_ = reqIDs

	upCtx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	upReq, err := http.NewRequestWithContext(upCtx, http.MethodPost, h.upstreamRaw, strings.NewReader(string(forwardBody)))
	if err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.InternalError, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http"), http.StatusBadGateway, "failed constructing upstream request")
		return
	}
	copySafeUpstreamHeaders(upReq.Header, r.Header, h.extraHeaders)
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json, text/event-stream")
	responseencoding.RequestIdentity(upReq.Header)
	if ver := sess.ProtocolVersion(); ver != "" {
		upReq.Header.Set(headerProtocolVer, ver)
	}
	h.upstreamMu.RLock()
	upSID := h.upstreamSessMap[sessID]
	h.upstreamMu.RUnlock()
	if upSID != "" {
		upReq.Header.Set(headerSessionID, upSID)
	}

	resp, err := h.httpClient.Do(upReq)
	if err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.ResponseIncomplete, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("mcp_http").WithRequestID(reqID), http.StatusBadGateway, "upstream MCP server unavailable")
		return
	}
	defer resp.Body.Close()
	if verr := protocol.ValidateResponse(resp); verr != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.MCPParseError, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http_protocol").WithRequestID(reqID), http.StatusBadGateway, "upstream MCP HTTP response rejected by Watchman protocol validation")
		return
	}

	const maxUpstreamSessions = 4096
	if newUpSID := strings.TrimSpace(resp.Header.Get(headerSessionID)); newUpSID != "" {
		h.upstreamMu.Lock()
		if _, exists := h.upstreamSessMap[sessID]; !exists && len(h.upstreamSessMap) >= maxUpstreamSessions {
			for k := range h.upstreamSessMap {
				delete(h.upstreamSessMap, k)
				break
			}
		}
		h.upstreamSessMap[sessID] = newUpSID
		h.upstreamMu.Unlock()
	}

	if responseencoding.HasNonIdentityContentEncoding(resp.Header) {
		if decErr := responseencoding.DecodeResponse(resp); decErr != nil {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.UnsupportedEncoding, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusBadGateway, "upstream MCP response encoding unsupported")
			return
		}
	}

	w.Header().Set(headerSessionID, sessID)
	w.Header().Set(headerWatchmanToken, sessID)

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		w.WriteHeader(resp.StatusCode)
		return
	}

	if transport.IsSSEContentType(resp.Header.Get("Content-Type")) {
		h.relaySSEResponse(w, r.Context(), resp, sess, tracker)
		return
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, h.maxBodyBytes+1))
	if err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.ResponseIncomplete, blockreason.SeverityHigh, blockreason.RetryLater).WithLayer("mcp_http").WithRequestID(reqID), http.StatusBadGateway, "upstream MCP HTTP response read failed")
		return
	}
	if int64(len(respBody)) > h.maxBodyBytes {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.ResponseSize, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusBadGateway, "upstream MCP response exceeds size cap")
		return
	}
	if !utf8.Valid(respBody) {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.MCPParseError, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusBadGateway, "upstream MCP response is not valid UTF-8")
		return
	}
	if len(strings.TrimSpace(string(respBody))) == 0 {
		w.WriteHeader(resp.StatusCode)
		return
	}

	respDec, outResp := h.inspector.InspectResponse(r.Context(), sess, respBody, tracker, "mcp_http")
	if !respDec.Allowed {
		blockreason.WriteJSONError(w, respDec.BlockInfo(reqID), http.StatusForbidden, "upstream MCP response blocked by Watchman")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(outResp)
}

func (h *HTTPHandler) relaySSEResponse(w http.ResponseWriter, ctx context.Context, resp *http.Response, sess *session.State, tracker *RequestTracker) {
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	if h.conns != nil {
		sid, aid := "", ""
		if sess != nil {
			sid = sess.ID()
			aid = sess.AgentID()
		}
		regID := h.conns.Register(sid, aid, func() {
			sseCancel()
			_ = resp.Body.Close()
		})
		defer h.conns.Unregister(regID)
	}

	streamCfg := config.Defaults().StreamingInspection
	if h.inspector != nil {
		if cfg := h.inspector.effectiveConfig(); cfg != nil {
			streamCfg = cfg.StreamingInspection
		}
	}
	maxEventBytes := streamCfg.MaxEventBytes
	if maxEventBytes <= 0 || (h.maxBodyBytes > 0 && h.maxBodyBytes < maxEventBytes) {
		maxEventBytes = h.maxBodyBytes
	}
	if maxEventBytes <= 0 {
		maxEventBytes = 1 << 20
	}
	if maxEventBytes > int64(maxInt) {
		maxEventBytes = int64(maxInt)
	}
	sse := transport.NewSSEReaderWithLimit(resp.Body, int(maxEventBytes))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		// Send response headers immediately. A GET SSE stream may stay idle until
		// a server notification arrives; clients must not block waiting for it.
		flusher.Flush()
	}

	bw := bufio.NewWriter(w)
	windowBytes := streamCfg.WindowBytes
	if windowBytes <= 0 {
		windowBytes = 512
	}
	rolling := httpstream.NewRollingWindow(windowBytes)
	maxEvents := streamCfg.MaxEvents
	if maxEvents <= 0 {
		maxEvents = 100000
	}
	maxTotal := streamCfg.MaxTotalBytes
	if h.maxBodyBytes > 0 && (maxTotal <= 0 || h.maxBodyBytes < maxTotal) {
		maxTotal = h.maxBodyBytes
	}
	streamAction := config.ActionWarn
	if h.inspector != nil {
		if cfg := h.inspector.effectiveConfig(); cfg != nil {
			streamAction = cfg.ResponseScanning.Action
		}
	}
	if streamAction == "" {
		streamAction = config.ActionWarn
	}
	if streamAction == config.ActionStrip {
		streamAction = config.ActionBlock
	}
	var totalBytes int64
	eventsForwarded := 0
	recordStreamCancel := func() {
		d := decision.Allow("mcp_http_sse", "response_stream")
		d.SetMeta("stream_cancelled", "true")
		d.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
		_ = h.emitDecision(context.WithoutCancel(sseCtx), "mcp_sse_cancelled", "SSE", "", "", d, "execution_failed")
	}
	limitBlock := func(summary string) {
		d := decision.Block("mcp_http_sse", "response", blockreason.ResponseSize, summary)
		d.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
		_ = h.emitDecision(sseCtx, "mcp_sse_limit", "SSE", "", "", d, "blocked")
		errMsg := jsonrpc.BuildErrorResponse(nil, jsonrpc.CodePolicyBlocked, "watchman blocked MCP SSE stream: inspection limit exceeded")
		_, _ = fmt.Fprintf(bw, "data: %s\n\n", errMsg)
		_ = bw.Flush()
		if flusher != nil {
			flusher.Flush()
		}
	}
	for evCount := 0; ; evCount++ {
		if sseCtx.Err() != nil {
			recordStreamCancel()
			return
		}
		if evCount >= maxEvents || (maxTotal > 0 && totalBytes >= maxTotal) {
			limitBlock(fmt.Sprintf("MCP SSE stream inspection limit exceeded (events=%d bytes=%d)", evCount, totalBytes))
			return
		}
		evData, err := sse.ReadMessage()
		if err != nil {
			if sseCtx.Err() != nil {
				recordStreamCancel()
				return
			}
			if !errors.Is(err, io.EOF) {
				errMsg := jsonrpc.BuildErrorResponse(nil, jsonrpc.CodeInternalError, "watchman aborted incomplete SSE stream")
				_, _ = fmt.Fprintf(bw, "data: %s\n\n", errMsg)
				_ = bw.Flush()
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		}
		totalBytes += int64(len(evData))
		if maxTotal > 0 && totalBytes > maxTotal {
			limitBlock(fmt.Sprintf("MCP SSE stream exceeds %d byte inspection cap", maxTotal))
			return
		}
		// Streamable HTTP servers may send an empty-data SSE priming event to
		// establish the event ID for resumability. It carries no JSON-RPC payload;
		// forward it unchanged instead of treating it as malformed JSON-RPC.
		if len(evData) == 0 {
			if sse.LastEventType() != "" {
				_, _ = fmt.Fprintf(bw, "event: %s\n", sse.LastEventType())
			}
			if sse.LastEventID() != "" {
				_, _ = fmt.Fprintf(bw, "id: %s\n", sse.LastEventID())
			}
			_, _ = fmt.Fprint(bw, "data: \n\n")
			_ = bw.Flush()
			if flusher != nil {
				flusher.Flush()
			}
			eventsForwarded++
			continue
		}
		if h.inspector != nil && h.inspector.Scanner != nil {
			combined := string(rolling.Add(sseInspectionText(evData)))
			host := h.inspector.targetHost()
			var suppress []config.SuppressEntry
			if cfg := h.inspector.effectiveConfig(); cfg != nil {
				suppress = cfg.Suppress
			}
			var stages []decision.Decision
			respRes := h.inspector.Scanner.ScanResponseWithSuppress(sseCtx, combined, host, suppress)
			if !respRes.Clean || respRes.InspectionIncomplete || len(respRes.WarnedMatches) > 0 {
				stages = append(stages, decision.FromResponseScan(respRes, streamAction, "mcp:"+h.upstreamRaw, "mcp_http_sse"))
			}
			dlpRes := h.inspector.Scanner.ScanTextForDLP(sseCtx, combined, scanner.WithInbound(), scanner.WithHost(host))
			if !dlpRes.Clean || dlpRes.InspectionIncomplete {
				stages = append(stages, decision.FromTextDLP(dlpRes, "mcp_sse_dlp", "mcp:"+h.upstreamRaw, "mcp_http_sse", streamAction))
			}
			if len(stages) > 0 {
				crossDec := decision.Combine(stages...)
				if !crossDec.Allowed {
					crossDec.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
					id := recoverTopID(evData)
					errMsg := jsonrpc.BuildErrorResponse(id, jsonrpc.CodePolicyBlocked, "watchman blocked MCP SSE event across stream boundary: "+string(crossDec.ReasonCode))
					_, _ = fmt.Fprintf(bw, "data: %s\n\n", errMsg)
					_ = bw.Flush()
					if flusher != nil {
						flusher.Flush()
					}
					_ = h.emitDecision(sseCtx, "mcp_sse_cross_event", "SSE", "", "", crossDec, "blocked")
					return
				}
			}
		}
		evDec, cleanEv := h.inspector.InspectResponse(sseCtx, sess, evData, tracker, "mcp_http_sse")
		if !evDec.Allowed {
			evDec.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
			id := recoverTopID(evData)
			errMsg := jsonrpc.BuildErrorResponse(id, jsonrpc.CodePolicyBlocked, "watchman blocked MCP SSE event: "+string(evDec.ReasonCode))
			_, _ = fmt.Fprintf(bw, "data: %s\n\n", errMsg)
			_ = bw.Flush()
			if flusher != nil {
				flusher.Flush()
			}
			_ = h.emitDecision(sseCtx, "mcp_sse_event_blocked", "SSE", "", "", evDec, "blocked")
			return
		}
		if sse.LastEventType() != "" {
			_, _ = fmt.Fprintf(bw, "event: %s\n", sse.LastEventType())
		}
		if sse.LastEventID() != "" {
			_, _ = fmt.Fprintf(bw, "id: %s\n", sse.LastEventID())
		}
		_, _ = fmt.Fprintf(bw, "data: %s\n\n", cleanEv)
		_ = bw.Flush()
		if flusher != nil {
			flusher.Flush()
		}
		eventsForwarded++
	}
}

// sseInspectionText extracts JSON-RPC string leaf values so cross-event
// detection sees adjacent text without JSON framing delimiters between them.
func sseInspectionText(evData []byte) []byte {
	ext, err := jsonrpc.ExtractFields(evData, jsonrpc.DefaultMaxDepth, jsonrpc.DefaultMaxNodes)
	if err != nil || ext.BudgetExceeded || len(ext.Texts) == 0 {
		return evData
	}
	parts := make([]string, 0, len(ext.Texts))
	for _, tv := range ext.Texts {
		if tv.Value == "" || tv.Path == "jsonrpc" || tv.Path == "method" || tv.Path == "id" {
			continue
		}
		parts = append(parts, tv.Value)
	}
	if len(parts) == 0 {
		return evData
	}
	return []byte(strings.Join(parts, "\n"))
}

func (h *HTTPHandler) handleGetSSE(w http.ResponseWriter, r *http.Request, reqID string) {
	sessID := strings.TrimSpace(r.Header.Get(headerSessionID))
	var sess *session.State
	if sessID != "" {
		s, ok := h.sessions.Get(sessID)
		if !ok {
			blockreason.WriteJSONError(w, blockreason.New(blockreason.MCPSessionBinding, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http").WithRequestID(reqID), http.StatusNotFound, "unknown or expired MCP session")
			return
		}
		sess = s
	}
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, h.upstreamRaw, nil)
	if err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.InternalError, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("mcp_http"), http.StatusBadGateway, "upstream GET SSE setup failed")
		return
	}
	copySafeUpstreamHeaders(upReq.Header, r.Header, h.extraHeaders)
	upReq.Header.Set("Accept", "text/event-stream")
	responseencoding.RequestIdentity(upReq.Header)
	resp, err := h.httpClient.Do(upReq)
	if err != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.ResponseIncomplete, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("mcp_http"), http.StatusBadGateway, "upstream GET SSE unavailable")
		return
	}
	defer resp.Body.Close()
	if verr := protocol.ValidateResponse(resp); verr != nil {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.MCPParseError, blockreason.SeverityHigh, blockreason.RetryNever).WithLayer("mcp_http_protocol").WithRequestID(reqID), http.StatusBadGateway, "upstream MCP SSE response rejected by Watchman protocol validation")
		return
	}
	if resp.StatusCode == http.StatusMethodNotAllowed {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !transport.IsSSEContentType(resp.Header.Get("Content-Type")) {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryNever).WithLayer("mcp_http"), http.StatusBadGateway, "upstream GET stream did not return text/event-stream")
		return
	}
	h.relaySSEResponse(w, r.Context(), resp, sess, nil)
}

const maxInt = int(^uint(0) >> 1)

func (h *HTTPHandler) handleDelete(w http.ResponseWriter, r *http.Request) {
	sessID := strings.TrimSpace(r.Header.Get(headerSessionID))
	if sessID != "" {
		h.sessions.Delete(sessID)
		h.upstreamMu.Lock()
		delete(h.upstreamSessMap, sessID)
		h.upstreamMu.Unlock()
		if h.inspector != nil && h.inspector.chains() != nil {
			h.inspector.chains().DeleteSession(sessID)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *HTTPHandler) auditEvent(evType, method, toolName, reqID string, d decision.Decision) {
	if h.inspector != nil && h.inspector.Audit != nil {
		h.inspector.Audit.LogDecision(evType, method, redact.URL(h.upstreamRaw), toolName, reqID, d)
	}
}

func (h *HTTPHandler) emitDecision(ctx context.Context, evType, method, toolName, reqID string, d decision.Decision, outcome string) error {
	h.auditEvent(evType, method, toolName, reqID, d)
	if h.inspector == nil {
		return nil
	}
	err := h.inspector.recordDecisionEvidence(ctx, evType, method, redact.URL(h.upstreamRaw), toolName, reqID, d, outcome)
	if err != nil && h.inspector.Audit != nil {
		h.inspector.Audit.Log(audit.Event{
			Type:       "evidence_persist_error",
			Transport:  d.Transport,
			Verdict:    decision.VerdictBlock,
			Layer:      "evidence",
			ReasonCode: blockreason.EvidenceFailure,
			RequestID:  reqID,
			Message:    redact.SanitizeLogString(err.Error()),
		})
	}
	return err
}

func copySafeUpstreamHeaders(dst, src, extras http.Header) {
	hopByHop := map[string]struct{}{
		"connection": {}, "keep-alive": {}, "proxy-authenticate": {},
		"proxy-authorization": {}, "proxy-connection": {}, "te": {}, "trailer": {}, "trailers": {},
		"transfer-encoding": {}, "upgrade": {}, "content-length": {},
		"accept-encoding": {}, "host": {}, "expect": {},
	}
	for k, vals := range src {
		if _, skip := hopByHop[strings.ToLower(k)]; skip {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	for k, vals := range extras {
		dst.Del(k)
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	_ = audit.DirectionClientToServer // keep audit package referenced cleanly
}
