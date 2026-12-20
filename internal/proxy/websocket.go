// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gobwas/ws"
	gobwasutil "github.com/gobwas/ws/wsutil"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/httpstream"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	wswrap "github.com/Sourojitbanerjee/WatchmanAI/internal/wsutil"
)

func isWebSocketUpgrade(r *http.Request) bool {
	if r == nil {
		return false
	}
	upgrade := strings.ToLower(strings.TrimSpace(r.Header.Get("Upgrade")))
	if upgrade != "websocket" {
		return false
	}
	for _, connVal := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

func (p *Proxy) handleWebSocket(w http.ResponseWriter, r *http.Request, forcedScheme string) {
	cfg := p.effectiveConfig()
	reqID := r.Header.Get("X-Request-Id")

	if !cfg.WebSocketProxy.Enabled {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryNever).WithLayer("websocket").WithRequestID(reqID), http.StatusForbidden, "websocket_proxy is disabled")
		return
	}

	targetURL := buildWSTargetURL(r, forcedScheme)
	if targetURL == "" {
		blockreason.WriteJSONError(w, blockreason.New(blockreason.BadRequest, blockreason.SeverityMedium, blockreason.RetryModified).WithLayer("websocket").WithRequestID(reqID), http.StatusBadRequest, "invalid WebSocket target URL")
		return
	}

	wsCtx := withProxyActionContext(r.Context(), r, TransportWebSocket, targetURL, nil)
	r = r.WithContext(wsCtx)

	// Validate destination through Phase 2 URL + WebSocket + SSRF pipeline.
	scanRes := p.scanner().ScanWebSocket(wsCtx, targetURL)
	urlDec := p.applyAdapter(wsCtx, decision.FromScannerResult(scanRes, targetURL, TransportWebSocket))
	if eErr := p.emitDecision(wsCtx, "websocket_handshake", r.Method, targetURL, reqID, urlDec, evidenceOutcomeFor(urlDec, false)); eErr != nil && urlDec.Allowed {
		evBlock := decision.Block(TransportWebSocket, "evidence", blockreason.EvidenceFailure, eErr.Error())
		blockreason.WriteJSONError(w, evBlock.BlockInfo(reqID), http.StatusForbidden, "WebSocket blocked: durable evidence persistence failed")
		return
	}
	if !urlDec.Allowed {
		blockreason.WriteJSONError(w, urlDec.BlockInfo(reqID), http.StatusForbidden, "WebSocket handshake blocked by Watchman security policy")
		return
	}

	// Evaluate request_policy against handshake HTTP route before upgrading.
	if m := p.ReqPolicy(); m != nil {
		uParsed, _ := url.Parse(targetURL)
		rpDec := p.applyAdapter(r.Context(), m.Evaluate(uParsed.Hostname(), r.Method, uParsed.Path, r.Header, nil, TransportWebSocket))
		if !rpDec.Allowed {
			_ = p.emitDecision(r.Context(), "websocket_request_policy", r.Method, targetURL, reqID, rpDec, "blocked")
			blockreason.WriteJSONError(w, rpDec.BlockInfo(reqID), http.StatusForbidden, "WebSocket route denied by request_policy")
			return
		}
	}

	select {
	case p.wsSem <- struct{}{}:
		defer func() { <-p.wsSem }()
	default:
		blockreason.WriteJSONError(w, blockreason.New(blockreason.WSCapacityExceeded, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("websocket").WithRequestID(reqID), http.StatusServiceUnavailable, "WebSocket connection limit reached")
		return
	}

	snap, hasSnap := SnapshotFromResult(targetURL, scanRes)
	var snapPtr *scanner.DialScanSnapshot
	if hasSnap {
		snapPtr = &snap
	}

	// Strip compression extensions & cookies according to policy before dialing upstream.
	dialHeaders := buildWSUpstreamHeaders(r, targetURL, cfg.WebSocketProxy)
	uParsed, _ := url.Parse(targetURL)
	dialCtx := ws.Dialer{
		Header:  ws.HandshakeHeaderHTTP(dialHeaders),
		NetDial: SafeDialContext(p.scanner(), 10*time.Second, snapPtr),
	}
	if strings.EqualFold(uParsed.Scheme, "wss") {
		dialCtx.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: uParsed.Hostname(),
			RootCAs:    p.UpstreamCAs,
		}
	}

	upConn, upBuf, _, err := dialCtx.Dial(r.Context(), targetURL)
	if err != nil {
		var dialBlock *DialBlockError
		if errors.As(err, &dialBlock) {
			_ = p.emitDecision(wsCtx, "ws_dial_blocked", r.Method, targetURL, reqID, decision.Block(TransportWebSocket, "ssrf", dialBlock.Reason, dialBlock.Detail), "blocked")
			blockreason.WriteJSONError(w, blockreason.New(dialBlock.Reason, blockreason.SeverityCritical, blockreason.RetryNever).WithLayer("ssrf").WithRequestID(reqID), http.StatusForbidden, "WebSocket dial blocked: "+dialBlock.Detail)
			return
		}
		blockreason.WriteJSONError(w, blockreason.New(blockreason.ResponseIncomplete, blockreason.SeverityMedium, blockreason.RetryLater).WithLayer("websocket").WithRequestID(reqID), http.StatusBadGateway, "upstream WebSocket dial failed: "+redact.SanitizeLogString(err.Error()))
		return
	}
	defer upConn.Close()

	var upReader io.Reader = upConn
	if upBuf != nil {
		upReader = upBuf
	}

	// Negotiate client WebSocket upgrade cleanly with compression extensions disabled when configured.
	upgrader := ws.HTTPUpgrader{
		Header: http.Header{"X-Watchman-Mediated": {"1"}},
	}
	if cfg.WebSocketProxy.StripCompression == nil || *cfg.WebSocketProxy.StripCompression {
		// Suppress Sec-WebSocket-Extensions so permessage-deflate cannot bypass frame scanning.
		r.Header.Del("Sec-WebSocket-Extensions")
	}
	clientConn, clientBuf, _, err := upgrader.Upgrade(r, w)
	if err != nil {
		return
	}
	defer clientConn.Close()

	var clientReader io.Reader = clientConn
	if clientBuf != nil && clientBuf.Reader != nil && clientBuf.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(clientBuf.Reader, clientConn)
	}

	sessID, agentID, _ := extractRequestIdentities(r)
	p.relayWebSocket(r.Context(), clientConn, clientReader, upConn, upReader, uParsed.Hostname(), targetURL, reqID, sessID, agentID, r.RemoteAddr, cfg)
}

func buildWSTargetURL(r *http.Request, forcedScheme string) string {
	scheme := forcedScheme
	if scheme == "" {
		if r.TLS != nil || strings.EqualFold(r.URL.Scheme, "https") || strings.EqualFold(r.URL.Scheme, "wss") {
			scheme = "wss"
		} else {
			scheme = "ws"
		}
	}
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	if host == "" {
		return ""
	}
	u := url.URL{
		Scheme:   scheme,
		Host:     host,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
	}
	return u.String()
}

func buildWSUpstreamHeaders(r *http.Request, targetURL string, cfg config.WebSocketProxy) http.Header {
	out := make(http.Header)
	for k, vs := range r.Header {
		lk := strings.ToLower(k)
		switch lk {
		case "upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "sec-websocket-accept":
			continue
		case "sec-websocket-extensions":
			if cfg.StripCompression == nil || *cfg.StripCompression {
				continue
			}
		case "cookie":
			if !cfg.ForwardCookies {
				continue
			}
		case "origin":
			if cfg.OriginPolicy != config.OriginPolicyForward {
				continue
			}
		}
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	if cfg.OriginPolicy != config.OriginPolicyForward {
		if u, err := url.Parse(targetURL); err == nil && u.Host != "" {
			originScheme := "http"
			if strings.EqualFold(u.Scheme, "wss") {
				originScheme = "https"
			}
			out.Set("Origin", originScheme+"://"+u.Host)
		}
	}
	return out
}

func (p *Proxy) relayWebSocket(
	parentCtx context.Context,
	clientConn net.Conn,
	clientReader io.Reader,
	upConn net.Conn,
	upReader io.Reader,
	hostname string,
	targetURL string,
	reqID string,
	sessID string,
	agentID string,
	clientIP string,
	cfg *config.Config,
) {
	maxMsg := cfg.WebSocketProxy.MaxMessageBytes
	if maxMsg <= 0 {
		maxMsg = 1048576
	}
	scanText := cfg.WebSocketProxy.ScanTextFrames == nil || *cfg.WebSocketProxy.ScanTextFrames
	allowBinary := cfg.WebSocketProxy.AllowBinaryFrames
	idleTimeout := time.Duration(cfg.WebSocketProxy.IdleTimeoutSeconds) * time.Second
	maxConn := time.Duration(cfg.WebSocketProxy.MaxConnectionSeconds) * time.Second

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	if p.Conns != nil {
		regID, regErr := p.Conns.RegisterBounded(sessID, agentID, cancel)
		if regErr != nil {
			return
		}
		defer p.Conns.Unregister(regID)
	}
	if maxConn > 0 {
		var ltCancel context.CancelFunc
		ctx, ltCancel = context.WithTimeout(ctx, maxConn)
		defer ltCancel()
	}
	go func() {
		<-ctx.Done()
		_ = clientConn.Close()
		_ = upConn.Close()
	}()

	clockStart := time.Now()
	var lastActivity atomic.Int64
	touch := func() { lastActivity.Store(time.Since(clockStart).Nanoseconds()) }
	idleExpired := func() bool {
		return idleTimeout > 0 && time.Since(clockStart)-time.Duration(lastActivity.Load()) >= idleTimeout
	}

	var clientWriteMu, upWriteMu sync.Mutex
	var wg sync.WaitGroup
	var clientForwarded, serverForwarded atomic.Int64
	var cleanClose, policyTerminated, idleTimedOut atomic.Bool
	rollingEnabled := cfg.StreamingInspection.Enabled == nil || *cfg.StreamingInspection.Enabled
	rollingWindow := cfg.StreamingInspection.WindowBytes
	if rollingWindow <= 0 {
		rollingWindow = 512
	}

	// Client -> Upstream pump.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		frag := wswrap.FragmentState{MaxBytes: maxMsg}
		var clientWindow *httpstream.RollingWindow
		if rollingEnabled {
			clientWindow = httpstream.NewRollingWindow(rollingWindow)
		}
		clientWarned := false
		for {
			if ctx.Err() != nil {
				return
			}
			if idleTimeout > 0 {
				_ = clientConn.SetReadDeadline(clockStart.Add(time.Duration(lastActivity.Load()) + idleTimeout))
			}
			hdr, err := ws.ReadHeader(clientReader)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && !idleExpired() {
					continue
				}
				if errors.As(err, &ne) && ne.Timeout() && idleExpired() {
					idleTimedOut.Store(true)
				}
				return
			}
			touch()
			if closeCode, closeReason := wswrap.ValidateFrameHeader(hdr, true, int64(maxMsg)); closeCode != 0 {
				clientWriteMu.Lock()
				wswrap.WriteCloseFrame(clientConn, closeCode, closeReason)
				clientWriteMu.Unlock()
				return
			}
			payload := make([]byte, int(hdr.Length))
			if len(payload) > 0 {
				if _, err := io.ReadFull(clientReader, payload); err != nil {
					return
				}
			}
			if hdr.Masked {
				ws.Cipher(payload, hdr.Mask, 0)
			}

			if hdr.OpCode.IsControl() {
				switch hdr.OpCode {
				case ws.OpClose:
					if closeCode, closeReason := wswrap.ValidateClosePayload(payload); closeCode != 0 {
						clientWriteMu.Lock()
						wswrap.WriteCloseFrame(clientConn, closeCode, closeReason)
						clientWriteMu.Unlock()
						return
					}
					cleanClose.Store(true)
					code, reason := ws.ParseCloseFrameData(payload)
					upWriteMu.Lock()
					wswrap.WriteClientCloseFrame(upConn, code, reason)
					upWriteMu.Unlock()
					return
				case ws.OpPing:
					upWriteMu.Lock()
					_ = upConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
					_ = gobwasutil.WriteClientMessage(upConn, ws.OpPing, payload)
					_ = upConn.SetWriteDeadline(time.Time{})
					upWriteMu.Unlock()
				case ws.OpPong:
					upWriteMu.Lock()
					_ = upConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
					_ = gobwasutil.WriteClientMessage(upConn, ws.OpPong, payload)
					_ = upConn.SetWriteDeadline(time.Time{})
					upWriteMu.Unlock()
				}
				continue
			}

			if (hdr.OpCode == ws.OpBinary || (hdr.OpCode == ws.OpContinuation && frag.Active && frag.Opcode == ws.OpBinary)) && !allowBinary {
				policyTerminated.Store(true)
				_ = p.emitDecision(ctx, "ws_binary_client", "WS", targetURL, reqID, decision.Block(TransportWebSocket, "websocket", blockreason.WSBinaryBlocked, "binary WebSocket frame rejected"), "blocked")
				clientWriteMu.Lock()
				wswrap.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, blockreason.New(blockreason.WSBinaryBlocked, blockreason.SeverityHigh, blockreason.RetryNever).WSCloseReason())
				clientWriteMu.Unlock()
				return
			}

			complete, msg, closeCode, closeReason := frag.Process(hdr, payload)
			if closeCode != 0 {
				clientWriteMu.Lock()
				wswrap.WriteCloseFrame(clientConn, closeCode, closeReason)
				clientWriteMu.Unlock()
				return
			}
			if !complete {
				continue
			}

			outOp := frag.Opcode
			if outOp == 0 {
				outOp = ws.OpText
			}
			if p.Engine != nil {
				wsFrameDec := p.Engine.AuthorizeTunnel(clientIP, sessID, agentID, TransportWebSocket, "WS_CLIENT_FRAME", targetURL)
				if !wsFrameDec.Allowed {
					policyTerminated.Store(true)
					_ = p.emitDecision(ctx, "ws_client_enforced", "WS", targetURL, reqID, wsFrameDec, evidenceOutcomeFor(wsFrameDec, false))
					clientWriteMu.Lock()
					wswrap.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, wsFrameDec.BlockInfo(reqID).WSCloseReason())
					clientWriteMu.Unlock()
					upWriteMu.Lock()
					wswrap.WriteClientCloseFrame(upConn, ws.StatusNormalClosure, "")
					upWriteMu.Unlock()
					return
				}
			}
			if outOp == ws.OpText {
				if !utf8.Valid(msg) {
					clientWriteMu.Lock()
					wswrap.WriteCloseFrame(clientConn, ws.StatusInvalidFramePayloadData, "invalid UTF-8")
					clientWriteMu.Unlock()
					return
				}
				if scanText && p.scanner() != nil {
					inspectText := string(msg)
					if clientWindow != nil {
						inspectText = string(clientWindow.Add(msg))
					}
					dlp := p.scanner().ScanTextForDLP(ctx, inspectText, scanner.WithHost(hostname))
					respRes := p.scanner().ScanResponseWithSuppress(ctx, inspectText, hostname, cfg.Suppress)
					var stages []decision.Decision
					if !dlp.Clean || dlp.InspectionIncomplete {
						stages = append(stages, decision.FromTextDLP(dlp, "websocket_dlp", hostname, TransportWebSocket, cfg.RequestBodyScanning.Action))
					}
					if !respRes.Clean || respRes.InspectionIncomplete || len(respRes.WarnedMatches) > 0 {
						stages = append(stages, decision.FromResponseScan(respRes, cfg.ResponseScanning.Action, hostname, TransportWebSocket))
					}
					if len(stages) > 0 {
						dec := p.applyAdapter(ctx, decision.Combine(stages...))
						if dec.Allowed && clientWarned {
							dec = decision.Allow(TransportWebSocket, "websocket")
						}
						if dec.Allowed && dec.Verdict == decision.VerdictWarn {
							clientWarned = true
						}
						dec.SetMeta("partial_forwarded", strconv.FormatBool(clientForwarded.Load() > 0))
						_ = audit.DirectionClientToServer
						if eErr := p.emitDecision(ctx, "ws_client_frame", "WS", targetURL, reqID, dec, evidenceOutcomeFor(dec, true)); (eErr != nil && dec.Allowed) || !dec.Allowed {
							policyTerminated.Store(true)
							if dec.Allowed {
								dec = decision.Block(TransportWebSocket, "evidence", blockreason.EvidenceFailure, eErr.Error())
							}
							clientWriteMu.Lock()
							wswrap.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, dec.BlockInfo(reqID).WSCloseReason())
							clientWriteMu.Unlock()
							upWriteMu.Lock()
							wswrap.WriteClientCloseFrame(upConn, ws.StatusNormalClosure, "")
							upWriteMu.Unlock()
							return
						}
					} else if eErr := p.recordEvidenceOnly(ctx, "ws_client_frame", "WS", targetURL, reqID, decision.Allow(TransportWebSocket, "websocket"), "allowed"); eErr != nil {
						p.logEvidenceFailure(TransportWebSocket, reqID, eErr)
						policyTerminated.Store(true)
						evBlock := decision.Block(TransportWebSocket, "evidence", blockreason.EvidenceFailure, eErr.Error())
						clientWriteMu.Lock()
						wswrap.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, evBlock.BlockInfo(reqID).WSCloseReason())
						clientWriteMu.Unlock()
						upWriteMu.Lock()
						wswrap.WriteClientCloseFrame(upConn, ws.StatusNormalClosure, "")
						upWriteMu.Unlock()
						return
					}
				}
			}
			upWriteMu.Lock()
			_ = upConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			werr := gobwasutil.WriteClientMessage(upConn, outOp, msg)
			_ = upConn.SetWriteDeadline(time.Time{})
			upWriteMu.Unlock()
			if werr != nil {
				return
			}
			clientForwarded.Add(1)
		}
	}()

	// Upstream -> Client pump.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		frag := wswrap.FragmentState{MaxBytes: maxMsg}
		var serverWindow *httpstream.RollingWindow
		if rollingEnabled {
			serverWindow = httpstream.NewRollingWindow(rollingWindow)
		}
		serverWarned := false
		for {
			if ctx.Err() != nil {
				return
			}
			if idleTimeout > 0 {
				_ = upConn.SetReadDeadline(clockStart.Add(time.Duration(lastActivity.Load()) + idleTimeout))
			}
			hdr, err := ws.ReadHeader(upReader)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && !idleExpired() {
					continue
				}
				if errors.As(err, &ne) && ne.Timeout() && idleExpired() {
					idleTimedOut.Store(true)
				}
				return
			}
			touch()
			if closeCode, closeReason := wswrap.ValidateFrameHeader(hdr, false, int64(maxMsg)); closeCode != 0 {
				clientWriteMu.Lock()
				wswrap.WriteCloseFrame(clientConn, closeCode, closeReason)
				clientWriteMu.Unlock()
				return
			}
			payload := make([]byte, int(hdr.Length))
			if len(payload) > 0 {
				if _, err := io.ReadFull(upReader, payload); err != nil {
					return
				}
			}
			if hdr.Masked {
				ws.Cipher(payload, hdr.Mask, 0)
			}

			if hdr.OpCode.IsControl() {
				switch hdr.OpCode {
				case ws.OpClose:
					if closeCode, closeReason := wswrap.ValidateClosePayload(payload); closeCode != 0 {
						clientWriteMu.Lock()
						wswrap.WriteCloseFrame(clientConn, closeCode, closeReason)
						clientWriteMu.Unlock()
						return
					}
					cleanClose.Store(true)
					code, reason := ws.ParseCloseFrameData(payload)
					clientWriteMu.Lock()
					wswrap.WriteCloseFrame(clientConn, code, reason)
					clientWriteMu.Unlock()
					return
				case ws.OpPing:
					clientWriteMu.Lock()
					_ = clientConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
					_ = gobwasutil.WriteServerMessage(clientConn, ws.OpPing, payload)
					_ = clientConn.SetWriteDeadline(time.Time{})
					clientWriteMu.Unlock()
				case ws.OpPong:
					clientWriteMu.Lock()
					_ = clientConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
					_ = gobwasutil.WriteServerMessage(clientConn, ws.OpPong, payload)
					_ = clientConn.SetWriteDeadline(time.Time{})
					clientWriteMu.Unlock()
				}
				continue
			}

			if (hdr.OpCode == ws.OpBinary || (hdr.OpCode == ws.OpContinuation && frag.Active && frag.Opcode == ws.OpBinary)) && !allowBinary {
				policyTerminated.Store(true)
				_ = p.emitDecision(ctx, "ws_binary_server", "WS", targetURL, reqID, decision.Block(TransportWebSocket, "websocket", blockreason.WSBinaryBlocked, "binary server WebSocket frame rejected"), "blocked")
				clientWriteMu.Lock()
				wswrap.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, blockreason.New(blockreason.WSBinaryBlocked, blockreason.SeverityHigh, blockreason.RetryNever).WSCloseReason())
				clientWriteMu.Unlock()
				return
			}

			complete, msg, closeCode, closeReason := frag.Process(hdr, payload)
			if closeCode != 0 {
				clientWriteMu.Lock()
				wswrap.WriteCloseFrame(clientConn, closeCode, closeReason)
				clientWriteMu.Unlock()
				return
			}
			if !complete {
				continue
			}

			outOp := frag.Opcode
			if outOp == 0 {
				outOp = ws.OpText
			}
			if p.Engine != nil {
				wsFrameDec := p.Engine.AuthorizeTunnel(clientIP, sessID, agentID, TransportWebSocket, "WS_SERVER_FRAME", targetURL)
				if !wsFrameDec.Allowed {
					policyTerminated.Store(true)
					_ = p.emitDecision(ctx, "ws_server_enforced", "WS", targetURL, reqID, wsFrameDec, evidenceOutcomeFor(wsFrameDec, false))
					clientWriteMu.Lock()
					wswrap.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, wsFrameDec.BlockInfo(reqID).WSCloseReason())
					clientWriteMu.Unlock()
					return
				}
			}
			if outOp == ws.OpText {
				if !utf8.Valid(msg) {
					clientWriteMu.Lock()
					wswrap.WriteCloseFrame(clientConn, ws.StatusInvalidFramePayloadData, "invalid UTF-8")
					clientWriteMu.Unlock()
					return
				}
				if scanText && p.scanner() != nil {
					inspectText := string(msg)
					if serverWindow != nil {
						inspectText = string(serverWindow.Add(msg))
					}
					respRes := p.scanner().ScanResponseWithSuppress(ctx, inspectText, hostname, cfg.Suppress)
					dlpRes := p.scanner().ScanTextForDLP(ctx, inspectText, scanner.WithInbound(), scanner.WithHost(hostname))
					var stages []decision.Decision
					if !respRes.Clean || respRes.InspectionIncomplete || len(respRes.WarnedMatches) > 0 {
						stages = append(stages, decision.FromResponseScan(respRes, cfg.ResponseScanning.Action, hostname, TransportWebSocket))
					}
					if !dlpRes.Clean || dlpRes.InspectionIncomplete {
						stages = append(stages, decision.FromTextDLP(dlpRes, "websocket_response_dlp", hostname, TransportWebSocket, cfg.ResponseScanning.Action))
					}
					if len(stages) > 0 {
						dResp := p.applyAdapter(ctx, decision.Combine(stages...))
						if dResp.Allowed && dResp.Verdict == decision.VerdictWarn && serverWarned {
							dResp = decision.Allow(TransportWebSocket, "response")
						}
						if dResp.Allowed && dResp.Verdict == decision.VerdictWarn {
							serverWarned = true
						}
						dResp.SetMeta("partial_forwarded", strconv.FormatBool(serverForwarded.Load() > 0))
						if eErr := p.emitDecision(ctx, "ws_server_frame", "WS", targetURL, reqID, dResp, evidenceOutcomeFor(dResp, true)); eErr != nil && dResp.Allowed {
							dResp = decision.Block(TransportWebSocket, "evidence", blockreason.EvidenceFailure, eErr.Error())
						}
						if !dResp.Allowed {
							policyTerminated.Store(true)
							clientWriteMu.Lock()
							wswrap.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, dResp.BlockInfo(reqID).WSCloseReason())
							clientWriteMu.Unlock()
							return
						}
						if len(dResp.ModifiedPayload) > 0 {
							msg = dResp.ModifiedPayload
						}
					} else if eErr := p.recordEvidenceOnly(ctx, "ws_server_frame", "WS", targetURL, reqID, decision.Allow(TransportWebSocket, "response"), "allowed"); eErr != nil {
						p.logEvidenceFailure(TransportWebSocket, reqID, eErr)
						policyTerminated.Store(true)
						evBlock := decision.Block(TransportWebSocket, "evidence", blockreason.EvidenceFailure, eErr.Error())
						clientWriteMu.Lock()
						wswrap.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, evBlock.BlockInfo(reqID).WSCloseReason())
						clientWriteMu.Unlock()
						return
					}
				}
			}

			clientWriteMu.Lock()
			_ = clientConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			werr := gobwasutil.WriteServerMessage(clientConn, outOp, msg)
			_ = clientConn.SetWriteDeadline(time.Time{})
			clientWriteMu.Unlock()
			if werr != nil {
				return
			}
			serverForwarded.Add(1)
		}
	}()

	wg.Wait()
	if cleanClose.Load() || policyTerminated.Load() {
		return
	}
	// Connection ended without a close handshake or a policy decision (client
	// cancellation, idle/max-connection timeout, or abrupt peer disconnect).
	// Record one terminal receipt with accurate partial-forwarding state.
	d := decision.Allow(TransportWebSocket, "websocket_stream")
	d.SetMeta("stream_cancelled", "true")
	d.SetMeta("partial_forwarded", strconv.FormatBool(clientForwarded.Load() > 0 || serverForwarded.Load() > 0))
	if idleTimedOut.Load() || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		d.SetMeta("stream_timeout", "true")
	}
	recCtx := parentCtx
	if recCtx == nil {
		recCtx = context.Background()
	} else {
		recCtx = context.WithoutCancel(recCtx)
	}
	if err := p.recordEvidenceOnly(recCtx, "websocket_stream", "WS", targetURL, reqID, d, "execution_failed"); err != nil {
		p.logEvidenceFailure(TransportWebSocket, reqID, err)
	}
}
