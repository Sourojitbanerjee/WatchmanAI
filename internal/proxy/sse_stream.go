// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/httpstream"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/responseencoding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

func isSSEContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(strings.TrimSpace(ct))
	if err != nil {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/event-stream")
	}
	return strings.EqualFold(mt, "text/event-stream")
}

// streamHTTPResponseSSE relays an HTTP SSE response event by event with bounded
// rolling inspection across event boundaries. It never buffers the whole stream.
// On a blocking violation it stops forwarding and records whether earlier events
// were already forwarded (partial_forwarded metadata + outcome).
func (p *Proxy) streamHTTPResponseSSE(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	targetHost, targetURL, reqID, transportName string,
	maxBytes int64,
) {
	cfg := p.effectiveConfig()
	streamCfg := cfg.StreamingInspection
	action := streamCfg.Action
	if action == "" {
		action = cfg.ResponseScanning.Action
	}
	if action == "" {
		action = config.ActionWarn
	}
	// Streaming "strip" cannot safely splice an instruction that spans events;
	// fail closed by treating it as block for streams.
	if action == config.ActionStrip {
		action = config.ActionBlock
	}

	if responseencoding.HasNonIdentityContentEncoding(resp.Header) {
		if err := responseencoding.DecodeResponse(resp); err != nil {
			d := p.applyAdapter(r.Context(), decision.Block(transportName, "response", blockreason.UnsupportedEncoding, "unsupported streaming response Content-Encoding"))
			_ = p.emitDecision(r.Context(), "http_response", r.Method, targetURL, reqID, d, "blocked")
			blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusBadGateway, "unsupported streaming response encoding")
			return
		}
	}

	maxEvent := streamCfg.MaxEventBytes
	if maxEvent > int64(maxInt) {
		maxEvent = int64(maxInt)
	}
	maxTotal := streamCfg.MaxTotalBytes
	if maxTotal <= 0 {
		maxTotal = maxBytes
	}
	if maxBytes > 0 && (maxTotal <= 0 || maxBytes < maxTotal) {
		maxTotal = maxBytes
	}
	windowBytes := streamCfg.WindowBytes
	if windowBytes <= 0 {
		windowBytes = 512
	}
	maxEvents := streamCfg.MaxEvents
	if maxEvents <= 0 {
		maxEvents = 100000
	}
	idleTimeout := time.Duration(streamCfg.IdleTimeoutSeconds) * time.Second

	normHost := destination.NormalizeHost(targetHost)
	streamCtx, streamCancel := context.WithCancel(r.Context())
	defer streamCancel()
	ctx := streamCtx
	if p.Conns != nil {
		sessID, agentID, _ := extractRequestIdentities(r)
		regID, regErr := p.registerTunnelCloseBounded(sessID, agentID, func() {
			_ = resp.Body.Close()
			streamCancel()
		})
		if regErr != nil {
			d := decision.Block(transportName, "stream_registry", blockreason.RateLimit, regErr.Error())
			_ = p.emitDecision(ctx, "http_response", r.Method, targetURL, reqID, d, "blocked")
			blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusTooManyRequests, "active stream capacity exceeded")
			return
		}
		defer p.unregisterTunnelClose(regID)
	}
	var sseBody io.Reader = resp.Body
	if maxTotal > 0 {
		sseBody = io.LimitReader(resp.Body, maxTotal+1)
	}
	reader := httpstream.NewSSEReader(sseBody, int(maxEvent))
	window := httpstream.NewRollingWindow(windowBytes)
	bw := bufio.NewWriter(w)

	var idleFired atomic.Bool
	var idleTimer *time.Timer
	if idleTimeout > 0 {
		idleTimer = time.AfterFunc(idleTimeout, func() {
			idleFired.Store(true)
			_ = resp.Body.Close()
		})
		defer idleTimer.Stop()
	}

	headersWritten := false
	eventsForwarded := 0
	totalBytes := int64(0)
	seen := make(map[string]struct{}, 16)
	cancelRecorded := false
	recordCancel := func() {
		if cancelRecorded {
			return
		}
		cancelRecorded = true
		d := decision.Allow(transportName, "response_stream")
		d.SetMeta("stream_cancelled", "true")
		d.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
		if err := p.recordEvidenceOnly(context.WithoutCancel(ctx), "http_response", r.Method, targetURL, reqID, d, "execution_failed"); err != nil {
			p.logEvidenceFailure(transportName, reqID, err)
		}
	}

	writeHeaders := func() {
		if headersWritten {
			return
		}
		for k, vs := range resp.Header {
			lk := strings.ToLower(k)
			if lk == "content-length" || lk == "content-encoding" || lk == "transfer-encoding" || lk == "connection" {
				continue
			}
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(resp.StatusCode)
		headersWritten = true
	}

	blockStream := func(d decision.Decision) {
		if headersWritten {
			payload, _ := json.Marshal(struct {
				Error  string `json:"error"`
				Reason string `json:"reason"`
			}{Error: "watchman_stream_blocked", Reason: string(d.ReasonCode)})
			_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", payload)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		} else {
			blockreason.WriteJSONError(w, d.BlockInfo(reqID), http.StatusForbidden, "streaming response blocked by Watchman security policy")
		}
	}

	flush := func() {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}

	for evCount := 0; ; evCount++ {
		if ctx.Err() != nil {
			recordCancel()
			return
		}
		if evCount >= maxEvents {
			d := p.applyAdapter(ctx, decision.Block(transportName, "response", blockreason.ResponseSize, fmt.Sprintf("SSE stream exceeds %d events", maxEvents)))
			d.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
			_ = p.emitDecision(ctx, "http_response", r.Method, targetURL, reqID, d, streamOutcome(true, eventsForwarded > 0))
			blockStream(d)
			return
		}
		if idleTimer != nil {
			idleTimer.Reset(idleTimeout)
		}
		ev, err := reader.Next()
		if err != nil {
			if ctx.Err() != nil {
				recordCancel()
				return
			}
			if errors.Is(err, io.EOF) {
				return
			}
			reason := blockreason.ResponseIncomplete
			summary := "incomplete or truncated SSE stream"
			if errors.Is(err, httpstream.ErrEventTooLarge) {
				reason = blockreason.ResponseSize
				summary = err.Error()
			} else if errors.Is(err, httpstream.ErrInvalidSSE) {
				reason = blockreason.BadRequest
				summary = "malformed SSE event rejected"
			} else if idleFired.Load() {
				reason = blockreason.ResponseIncomplete
				summary = "SSE stream idle timeout exceeded"
			}
			d := p.applyAdapter(ctx, decision.Block(transportName, "response", reason, summary))
			d.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
			_ = p.emitDecision(ctx, "http_response", r.Method, targetURL, reqID, d, streamOutcome(true, eventsForwarded > 0))
			blockStream(d)
			return
		}
		totalBytes += int64(len(ev.Data) + len(ev.Event) + len(ev.ID))
		if maxTotal > 0 && totalBytes > maxTotal {
			d := p.applyAdapter(ctx, decision.Block(transportName, "response", blockreason.ResponseSize, fmt.Sprintf("SSE stream exceeds %d byte inspection cap", maxTotal)))
			d.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
			_ = p.emitDecision(ctx, "http_response", r.Method, targetURL, reqID, d, streamOutcome(true, eventsForwarded > 0))
			blockStream(d)
			return
		}

		combined := string(window.Add(ev.Data))
		respRes := p.scanner().ScanResponseWithSuppress(ctx, combined, normHost, cfg.Suppress)
		dlpRes := p.scanner().ScanTextForDLP(ctx, combined, scanner.WithInbound(), scanner.WithHost(normHost))

		var stageDecisions []decision.Decision
		if !respRes.Clean || respRes.InspectionIncomplete || len(respRes.WarnedMatches) > 0 {
			stageDecisions = append(stageDecisions, decision.FromResponseScan(respRes, action, targetURL, transportName))
		}
		if !dlpRes.Clean || dlpRes.InspectionIncomplete {
			stageDecisions = append(stageDecisions, decision.FromTextDLP(dlpRes, "response_dlp", targetURL, transportName, action))
		}

		if len(stageDecisions) > 0 {
			evDec := p.applyAdapter(ctx, decision.Combine(stageDecisions...))
			key := streamDecisionKey(evDec)
			_, already := seen[key]
			if !evDec.Allowed {
				evDec.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
				outcome := streamOutcome(true, eventsForwarded > 0)
				if eErr := p.emitDecision(ctx, "http_response", r.Method, targetURL, reqID, evDec, outcome); eErr != nil && evDec.Allowed {
					evDec = decision.Block(transportName, "evidence", blockreason.EvidenceFailure, eErr.Error())
				}
				blockStream(evDec)
				return
			}
			// WARN: report once per unique rule set while content continues.
			if !already || evDec.Verdict == decision.VerdictRequireApproval {
				if len(seen) < 1024 {
					seen[key] = struct{}{}
				}
				evDec.SetMeta("partial_forwarded", strconv.FormatBool(eventsForwarded > 0))
				if eErr := p.emitDecision(ctx, "http_response", r.Method, targetURL, reqID, evDec, evidenceOutcomeFor(evDec, true)); eErr != nil {
					evDec = decision.Block(transportName, "evidence", blockreason.EvidenceFailure, eErr.Error())
					blockStream(evDec)
					return
				}
			}
		}

		writeHeaders()
		if werr := httpstream.FormatEvent(bw, ev); werr != nil {
			recordCancel()
			return
		}
		if werr := bw.Flush(); werr != nil {
			recordCancel()
			return
		}
		flush()
		eventsForwarded++
	}
}

const maxInt = int(^uint(0) >> 1)

func streamDecisionKey(d decision.Decision) string {
	var parts []string
	for _, f := range d.Findings {
		parts = append(parts, f.RuleID)
	}
	if len(parts) == 0 {
		return string(d.ReasonCode)
	}
	return strings.Join(parts, ",")
}

// streamOutcome returns a receipt-valid outcome. Partial forwarding is
// reported through Decision metadata (partial_forwarded), because the receipt
// outcome vocabulary has no distinct partial-block value.
func streamOutcome(blocked, partial bool) string {
	if !blocked {
		if partial {
			return "executed"
		}
		return "allowed"
	}
	return "blocked"
}
