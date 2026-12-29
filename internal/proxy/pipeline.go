// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/a2amethods"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/jsonrpc"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/media"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/reqpolicy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/responseencoding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/shield"
)

const (
	maxMultipartParts = 100
	maxFilenameBytes  = 256
	// bodyRewrittenMeta marks decisions where the inspected request body was
	// decoded and rewritten, so forwarding must drop the original Content-Encoding.
	bodyRewrittenMeta = "request_body_rewritten"
)

// InspectHTTPRequest evaluates HTTP request headers, body (with encoding/form/multipart/JSON
// parsing), declarative request_policy, and A2A RPC payloads through Phase 2 scanners.
func (p *Proxy) InspectHTTPRequest(ctx context.Context, r *http.Request, host, transport string) (decision.Decision, []byte, error) {
	cfg := p.effectiveConfig()
	var stages []decision.Decision

	// 1. Header DLP inspection (only when scan_headers is enabled; never logs raw secret tokens).
	if p.scanner() != nil && cfg.RequestBodyScanning.Enabled && cfg.RequestBodyScanning.ScanHeaders {
		stages = append(stages, inspectRequestHeaders(ctx, p.scanner(), cfg, r.Header, host, transport))
	}

	maxBody := cfg.RequestBodyScanning.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 5 * 1024 * 1024
	}
	var bodyBytes []byte
	var err error
	if r.Body != nil {
		bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil {
			return decision.Block(transport, "request_body", blockreason.BadRequest, "failed reading request body"), nil, err
		}
		if int64(len(bodyBytes)) > maxBody {
			return decision.Block(transport, "request_body", blockreason.RequestBodyInspectionLimit, fmt.Sprintf("request body exceeds %d byte limit", maxBody)), nil, nil
		}
	}

	decodedBody := bodyBytes
	if len(bodyBytes) > 0 && r.Header.Get("Content-Encoding") != "" && !strings.EqualFold(r.Header.Get("Content-Encoding"), "identity") {
		decodedBody, err = responseencoding.DecodeRequestBody(r.Header.Values("Content-Encoding"), bodyBytes, maxBody)
		if err != nil {
			return decision.Block(transport, "request_body", blockreason.UnsupportedEncoding, "unsupported or invalid Content-Encoding on request body"), nil, nil
		}
	}

	// 2. Declarative request_policy (route, method-override, GraphQL, discriminator).
	if m := p.ReqPolicy(); m != nil {
		stages = append(stages, m.Evaluate(host, r.Method, r.URL.Path, r.Header, decodedBody, transport))
	}

	// 3. Body DLP, multipart upload inspection, entropy, and optional A2A scanning.
	rewrittenBody := bodyBytes
	bodyRewritten := false
	if len(decodedBody) > 0 && p.scanner() != nil && cfg.RequestBodyScanning.Enabled {
		ct := r.Header.Get("Content-Type")
		bodyDec, modDecoded := inspectDecodedBody(ctx, p.scanner(), cfg, ct, decodedBody, host, transport)
		stages = append(stages, bodyDec)
		if len(modDecoded) > 0 {
			rewrittenBody = modDecoded
			bodyRewritten = true
		}
	}

	if len(decodedBody) > 0 && cfg.A2AScanning.Enabled && looksLikeA2ARequest(r.URL.Path, decodedBody) {
		stages = append(stages, mcp.ScanA2APayload(ctx, decodedBody, p.scanner(), cfg.A2AScanning, "request", transport))
	}

	reqCtx := withProxyActionContext(ctx, r, transport, r.URL.String(), decodedBody)
	finalDec := p.applyAdapter(reqCtx, decision.Combine(stages...))
	if !finalDec.Allowed {
		return finalDec, nil, nil
	}
	if bodyRewritten {
		finalDec.SetMeta(bodyRewrittenMeta, "true")
	}
	return finalDec, rewrittenBody, nil
}

func inspectRequestHeaders(ctx context.Context, sc *scanner.Scanner, cfg *config.Config, headers http.Header, host, transport string) decision.Decision {
	sensitiveSet := make(map[string]struct{}, len(cfg.RequestBodyScanning.SensitiveHeaders))
	for _, h := range cfg.RequestBodyScanning.SensitiveHeaders {
		sensitiveSet[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	var vals []string
	for name, vs := range headers {
		lower := strings.ToLower(name)
		if cfg.RequestBodyScanning.HeaderMode != config.HeaderModeAll {
			if _, ok := sensitiveSet[lower]; !ok && !redact.IsSensitiveHeader(lower) {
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
		return decision.Allow(transport, "request_headers")
	}
	dlp := sc.ScanTextForDLP(ctx, strings.Join(vals, "\n"), scanner.WithHost(host))
	return decision.FromTextDLP(dlp, "request_headers", redact.SanitizeLogString(host)+":headers", transport, cfg.RequestBodyScanning.Action)
}

func inspectDecodedBody(ctx context.Context, sc *scanner.Scanner, cfg *config.Config, contentType string, body []byte, host, transport string) (decision.Decision, []byte) {
	mt, params, _ := mime.ParseMediaType(strings.TrimSpace(contentType))
	var texts []string

	switch strings.ToLower(mt) {
	case "multipart/form-data":
		boundary := params["boundary"]
		if boundary == "" {
			return decision.Block(transport, "request_body", blockreason.BadRequest, "multipart body missing boundary"), nil
		}
		mr := multipart.NewReader(bytes.NewReader(body), boundary)
		partCount := 0
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return decision.Block(transport, "request_body", blockreason.BadRequest, "malformed multipart upload"), nil
			}
			partCount++
			if partCount > maxMultipartParts {
				_ = part.Close()
				return decision.Block(transport, "request_body", blockreason.RequestBodyInspectionLimit, "multipart part count exceeds limit"), nil
			}
			fn := part.FileName()
			rawFN := rawMultipartFilename(part)
			if len(fn) > maxFilenameBytes || len(rawFN) > maxFilenameBytes {
				_ = part.Close()
				return decision.Block(transport, "request_body", blockreason.RequestBodyInspectionLimit, "multipart filename exceeds byte cap"), nil
			}
			if hasUnsafeMultipartFilename(rawFN) || hasUnsafeMultipartFilename(fn) {
				_ = part.Close()
				return decision.Block(transport, "request_body", blockreason.BadRequest, "multipart filename contains null byte or path traversal"), nil
			}
			if rawFN != "" {
				texts = append(texts, rawFN)
			} else if fn != "" {
				texts = append(texts, fn)
			}
			pdata, rerr := io.ReadAll(io.LimitReader(part, 1024*1024+1))
			_ = part.Close()
			if rerr != nil {
				return decision.Block(transport, "request_body", blockreason.BadRequest, "failed reading multipart part"), nil
			}
			if len(pdata) > 1024*1024 {
				return decision.Block(transport, "request_body", blockreason.RequestBodyInspectionLimit, "multipart part exceeds inspection limit"), nil
			}
			if len(pdata) > 0 {
				texts = append(texts, string(pdata))
			}
		}
	case "application/x-www-form-urlencoded":
		parsed, err := url.ParseQuery(string(body))
		if err != nil {
			return decision.Block(transport, "request_body", blockreason.BadRequest, "invalid form-urlencoded body"), nil
		}
		for k, vs := range parsed {
			texts = append(texts, k)
			texts = append(texts, vs...)
		}
	case "application/json":
		ext, err := jsonrpc.ExtractFields(body, jsonrpc.DefaultMaxDepth, jsonrpc.DefaultMaxNodes)
		if err == nil {
			for _, t := range ext.Texts {
				texts = append(texts, t.Value)
			}
			for _, u := range ext.URLs {
				r := sc.Scan(ctx, u.Value)
				if !r.Allowed {
					return decision.FromScannerResult(r, u.Value, transport), nil
				}
			}
		}
		texts = append(texts, string(body))
	default:
		texts = append(texts, string(body))
	}

	joined := strings.Join(texts, "\n")
	dlp := sc.ScanTextForDLP(ctx, joined, scanner.WithHost(host))
	dlpDec := decision.FromTextDLP(dlp, "request_body", host, transport, cfg.RequestBodyScanning.Action)

	if dlpDec.Allowed && cfg.RequestBodyScanning.Action == config.ActionRedact && !dlp.Clean {
		if mt == "application/json" {
			if out, count, err := redact.JSONPayload(ctx, sc, body); err == nil && count > 0 {
				return dlpDec, out
			}
		} else if outStr, count := redact.StringWithScanner(ctx, sc, string(body)); count > 0 {
			return dlpDec, []byte(outStr)
		}
	}

	// Content entropy inspection when enabled and not excluded for target host.
	if cfg.RequestBodyScanning.ContentEntropyEnabled &&
		!destination.MatchesDomainList(destination.NormalizeHost(host), cfg.RequestBodyScanning.ContentEntropyExclusions) {
		minLen := cfg.RequestBodyScanning.ContentEntropyMinLength
		if minLen <= 0 {
			minLen = 32
		}
		if hits := scanner.ScanContentEntropy(joined, minLen, cfg.RequestBodyScanning.ContentEntropyThreshold); len(hits) > 0 {
			hit := hits[0]
			f := finding.Finding{
				ID:               finding.DeterministicID("body_entropy", host, redact.Placeholder("entropy", 1)),
				Scanner:          "body_entropy",
				RuleID:           "high_entropy_body_token",
				Category:         finding.CategoryEntropy,
				Severity:         config.SeverityMedium,
				Action:           cfg.RequestBodyScanning.ContentEntropyAction,
				Location:         host,
				Reason:           fmt.Sprintf("high-entropy token (len=%d) in outbound body", hit.Length),
				RedactedEvidence: finding.RedactValue(joined[hit.Position : hit.Position+hit.Length]),
			}
			if cfg.RequestBodyScanning.ContentEntropyAction == config.ActionBlock {
				return decision.Combine(dlpDec, decision.Block(transport, "body_entropy", blockreason.ContentEntropy, f.Reason, f)), nil
			}
			dlpDec = decision.Combine(dlpDec, decision.Warn(transport, "body_entropy", blockreason.ContentEntropy, f.Reason, f))
		}
	}

	return dlpDec, nil
}

// InspectHTTPResponse mediates upstream HTTP responses: compression decoding,
// max response byte enforcement, media policy (audio/video block + EXIF strip),
// Browser Shield HTML/SVG sanitization, and prompt-injection/DLP scanning.
func (p *Proxy) InspectHTTPResponse(
	ctx context.Context,
	resp *http.Response,
	targetHost string,
	maxBytes int64,
	transport string,
) (decision.Decision, []byte, string, error) {
	cfg := p.effectiveConfig()
	if maxBytes <= 0 {
		maxBytes = cfg.ResponseScanning.MaxScanBytes
	}
	if maxBytes <= 0 {
		maxBytes = 10 * 1024 * 1024
	}

	if responseencoding.HasNonIdentityContentEncoding(resp.Header) {
		if err := responseencoding.DecodeResponse(resp); err != nil {
			return p.applyAdapter(ctx, decision.Block(transport, "response", blockreason.UnsupportedEncoding, "unsupported response Content-Encoding")), nil, "", nil
		}
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return p.applyAdapter(ctx, decision.Block(transport, "response", blockreason.ResponseIncomplete, "incomplete upstream response body")), nil, "", err
	}
	if int64(len(raw)) > maxBytes {
		return p.applyAdapter(ctx, decision.Block(transport, "response", blockreason.ResponseSize, fmt.Sprintf("response exceeds %d byte cap", maxBytes))), nil, "", nil
	}
	if p.scanner() != nil && targetHost != "" {
		p.scanner().RecordTransferBytes(destination.NormalizeHost(targetHost), len(raw))
	}

	ct := resp.Header.Get("Content-Type")
	var stages []decision.Decision
	currentBody := raw
	newCT := ct

	// 1. Media Policy enforcement.
	mp := cfg.MediaPolicy
	mpEnabled := mp.Enabled == nil || *mp.Enabled
	if mpEnabled {
		if mp.MaxBytes > 0 && int64(len(currentBody)) > mp.MaxBytes && (media.IsAudioOrVideo(ct) || media.IsSupportedImage(ct)) {
			return p.applyAdapter(ctx, decision.Block(transport, "media_policy", blockreason.MediaPolicy, "media payload exceeds media_policy.max_bytes")), nil, "", nil
		}
		if (mp.StripAudioVideo == nil || *mp.StripAudioVideo) && media.IsAudioOrVideo(ct) {
			return p.applyAdapter(ctx, decision.Block(transport, "media_policy", blockreason.MediaPolicy, "audio/video media blocked by media_policy.strip_audio_video")), nil, "", nil
		}
		if len(mp.AllowedTypes) > 0 && !matchesAllowedMediaType(ct, mp.AllowedTypes) {
			return p.applyAdapter(ctx, decision.Block(transport, "media_policy", blockreason.MediaPolicy, fmt.Sprintf("content type %q not in media_policy.allowed_types", ct))), nil, "", nil
		}
		if mp.StripMetadata == nil || *mp.StripMetadata {
			stripped, serr := media.StripMetadata(ct, currentBody)
			if serr != nil {
				return p.applyAdapter(ctx, decision.Block(transport, "media_policy", blockreason.MediaPolicy, "malformed media signature rejected: "+serr.Error())), nil, "", nil
			}
			if stripped.Changed() {
				currentBody = stripped.Data
				stages = append(stages, decision.Warn(transport, "media_policy", blockreason.MediaPolicy, fmt.Sprintf("stripped %d metadata segment(s) (%d bytes) from %s", stripped.SegmentsRemoved, stripped.BytesRemoved, stripped.Format)))
			}
		}
	}

	// Skip text prompt-injection scan on verified binary images after media checks.
	if media.IsSupportedImage(ct) {
		dec := p.applyAdapter(ctx, decision.Combine(stages...))
		return dec, currentBody, newCT, nil
	}

	// 2. Browser Shield sanitization on HTML / XHTML / SVG responses.
	normHost := destination.NormalizeHost(targetHost)
	if cfg.BrowserShield.Enabled && !destination.MatchesDomainList(normHost, cfg.BrowserShield.ExemptDomains) {
		if p.shieldEngine != nil {
			oversized := cfg.BrowserShield.MaxShieldBytes > 0 && int64(len(currentBody)) > cfg.BrowserShield.MaxShieldBytes
			shieldBody := currentBody
			if oversized {
				switch cfg.BrowserShield.OversizeAction {
				case config.ShieldOversizeBlock:
					return p.applyAdapter(ctx, decision.Block(transport, "browser_shield", blockreason.BrowserShield, "HTML body exceeds browser_shield.max_shield_bytes")), nil, "", nil
				case config.ShieldOversizeScanHead, "":
					shieldBody = currentBody[:cfg.BrowserShield.MaxShieldBytes]
				case config.ShieldOversizeAllow:
					shieldBody = nil
					stages = append(stages, decision.Warn(transport, "browser_shield", blockreason.BrowserShield, "HTML body exceeded browser_shield.max_shield_bytes; sanitization skipped by policy"))
				}
			}
			if len(shieldBody) > 0 {
				sRes := p.shieldEngine.Rewrite(ct, shieldBody, cfg.BrowserShield)
				if sRes.Rewritten {
					if oversized {
						tail := currentBody[cfg.BrowserShield.MaxShieldBytes:]
						rebuilt := make([]byte, 0, len(sRes.Content)+len(tail))
						rebuilt = append(rebuilt, sRes.Content...)
						rebuilt = append(rebuilt, tail...)
						currentBody = rebuilt
					} else {
						currentBody = sRes.Content
					}
					stages = append(stages, decision.Warn(transport, "browser_shield", blockreason.BrowserShield,
						fmt.Sprintf("browser shield sanitized HTML traps (ext=%d trap=%d tracking=%d svg=%d)",
							sRes.ExtensionHits, sRes.TrapHits, sRes.TrackingHits, sRes.SVGHits)))
				}
			}
		}
	}

	// 3. A2A Agent Card or JSON-RPC response inspection when enabled.
	if cfg.A2AScanning.Enabled && mcp.LooksLikeAgentCard(currentBody) {
		stages = append(stages, mcp.ScanAgentCard(ctx, currentBody, p.scanner(), cfg.A2AScanning, p.cardBaseline, targetHost, transport))
	}

	// 4. Phase 2 prompt injection & inbound DLP scan (HTML scans BOTH visible & hidden text!).
	if p.scanner() != nil {
		scanText := string(currentBody)
		if isHTMLContentType(ct) {
			vis, hid := shield.ExtractTextAndTraps(raw) // scan original pre-shield hidden traps too!
			if hid != "" {
				scanText = vis + "\n" + hid
			} else if vis != "" {
				scanText = vis
			}
		}
		respRes := p.scanner().ScanResponseWithSuppress(ctx, scanText, normHost, cfg.Suppress)
		if !respRes.Clean || respRes.InspectionIncomplete || len(respRes.WarnedMatches) > 0 {
			dResp := decision.FromResponseScan(respRes, cfg.ResponseScanning.Action, targetHost, transport)
			if dResp.Verdict == decision.VerdictBlock || dResp.Verdict == decision.VerdictWarn {
				if cfg.ResponseScanning.Action == config.ActionStrip && respRes.TransformedContent != "" && dResp.Allowed {
					currentBody = []byte(respRes.TransformedContent)
				}
			}
			stages = append(stages, dResp)
		}
		dlpInbound := p.scanner().ScanTextForDLP(ctx, scanText, scanner.WithInbound(), scanner.WithHost(normHost))
		if !dlpInbound.Clean || dlpInbound.InspectionIncomplete {
			stages = append(stages, decision.FromTextDLP(dlpInbound, "response_dlp", targetHost, transport, config.ActionWarn))
		}
	}

	finalDec := p.applyAdapter(ctx, decision.Combine(stages...))
	if !finalDec.Allowed {
		return finalDec, nil, "", nil
	}
	return finalDec, currentBody, newCT, nil
}

func matchesAllowedMediaType(ct string, allowed []string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(strings.TrimSpace(ct))
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(ct))
	} else {
		mt = strings.ToLower(mt)
	}
	for _, entry := range allowed {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == mt || (strings.HasSuffix(e, "/*") && strings.HasPrefix(mt, strings.TrimSuffix(e, "*"))) {
			return true
		}
	}
	return false
}

func isHTMLContentType(ct string) bool {
	mt, _, err := mime.ParseMediaType(strings.TrimSpace(ct))
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(ct))
	} else {
		mt = strings.ToLower(mt)
	}
	return mt == "text/html" || mt == "application/xhtml+xml"
}

func looksLikeA2ARequest(urlPath string, body []byte) bool {
	if strings.Contains(strings.ToLower(urlPath), "/a2a") {
		return true
	}
	var env struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(body, &env) == nil && a2amethods.Is(env.Method) {
		return true
	}
	return false
}

// suppressunused reqpolicy import check when needed cleanly.
var _ = reqpolicy.NormalizePath

func rawMultipartFilename(part *multipart.Part) string {
	if part == nil {
		return ""
	}
	disp := part.Header.Get("Content-Disposition")
	if disp == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(disp)
	if err != nil {
		// Fall back to raw header text so malformed dispositions still get checked for traversal/NUL.
		return disp
	}
	if fn := params["filename"]; fn != "" {
		return fn
	}
	return params["filename*"]
}

func hasUnsafeMultipartFilename(fn string) bool {
	if fn == "" {
		return false
	}
	if strings.ContainsRune(fn, '\x00') {
		return true
	}
	if strings.HasPrefix(fn, "/") || strings.HasPrefix(fn, "\\") {
		return true
	}
	if len(fn) >= 2 && ((fn[0] >= 'a' && fn[0] <= 'z') || (fn[0] >= 'A' && fn[0] <= 'Z')) && fn[1] == ':' {
		return true
	}
	norm := strings.ReplaceAll(fn, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
