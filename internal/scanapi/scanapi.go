// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package scanapi implements Watchman's standalone evaluation-plane JSON API
// (POST /api/v1/scan, GET /healthz) allowing any language, CI job, or agent
// runtime to request deterministic URL, DLP, prompt-injection, Unicode,
// control-file, and tool-call verdicts without routing through a proxy.
package scanapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/filescan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/policy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

const (
	maxScanBodyBytes = 1024 * 1024
	maxAuthFailures  = 10
	authFailWindow   = 60 * time.Second
	maxTrackedPeers  = 1024
)

// Request represents one JSON scan submission to POST /api/v1/scan.
type Request struct {
	Kind  string `json:"kind"` // url | dlp | prompt_injection | unicode | control_file | tool_call
	Input struct {
		URL       string          `json:"url,omitempty"`
		Text      string          `json:"text,omitempty"`
		Content   string          `json:"content,omitempty"`
		ToolName  string          `json:"tool_name,omitempty"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	} `json:"input"`
	Context struct {
		RequestID string `json:"request_id,omitempty"`
		SessionID string `json:"session_id,omitempty"`
		AgentID   string `json:"agent_id,omitempty"`
	} `json:"context,omitempty"`
}

// Response is the structured verdict returned by POST /api/v1/scan.
type Response struct {
	Allowed    bool     `json:"allowed"`
	Verdict    string   `json:"verdict"`
	Kind       string   `json:"kind"`
	ReasonCode string   `json:"reason_code,omitempty"`
	Findings   []string `json:"findings,omitempty"`
	RequestID  string   `json:"request_id,omitempty"`
}

type failBucket struct {
	count int
	start time.Time
}

// Handler serves POST /api/v1/scan and GET /healthz with constant-time bearer
// authentication and per-peer brute-force throttling.
type Handler struct {
	cfg        *config.Config
	scanner    *scanner.Scanner
	toolPolicy *policy.Config
	tokenHash  [32]byte
	hasToken   bool
	now        func() time.Time

	mu       sync.Mutex
	failures map[string]failBucket
}

// New constructs a Scan API Handler.
func New(cfg *config.Config, sc *scanner.Scanner, bearerToken string) (*Handler, error) {
	if cfg == nil {
		cfg = config.Defaults()
	}
	var tp *policy.Config
	if cfg.MCPToolPolicy.Enabled {
		var err error
		tp, err = policy.New(cfg.MCPToolPolicy)
		if err != nil {
			return nil, err
		}
	}
	h := &Handler{
		cfg:        cfg,
		scanner:    sc,
		toolPolicy: tp,
		hasToken:   strings.TrimSpace(bearerToken) != "",
		now:        time.Now,
		failures:   make(map[string]failBucket),
	}
	if h.hasToken {
		h.tokenHash = sha256.Sum256([]byte(strings.TrimSpace(bearerToken)))
	}
	return h, nil
}

// ServeHTTP dispatches /healthz and POST /api/v1/scan strictly.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/scan":
		h.handleScan(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (h *Handler) handleScan(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	limited := io.LimitReader(r.Body, maxScanBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil || len(raw) > maxScanBodyBytes {
		http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	if err := jsonscan.RejectDuplicateKeys(raw); err != nil {
		http.Error(w, "invalid or ambiguous JSON payload", http.StatusBadRequest)
		return
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		http.Error(w, "malformed JSON request", http.StatusBadRequest)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	resp := Response{
		Allowed:   true,
		Verdict:   "allow",
		Kind:      kind,
		RequestID: req.Context.RequestID,
	}

	switch kind {
	case "url":
		if strings.TrimSpace(req.Input.URL) == "" {
			http.Error(w, "input.url is required", http.StatusBadRequest)
			return
		}
		res := h.scanner.Scan(r.Context(), req.Input.URL)
		d := decision.FromScannerResult(res, req.Input.URL, "scan_api")
		resp.Allowed = d.Allowed
		if !d.Allowed {
			resp.Verdict = "block"
			resp.ReasonCode = string(d.ReasonCode)
			if res.Reason != "" {
				resp.Findings = append(resp.Findings, res.Reason)
			}
		} else if len(res.WarnMatches) > 0 {
			resp.Verdict = "warn"
			for _, wm := range res.WarnMatches {
				resp.Findings = append(resp.Findings, wm.PatternName)
			}
		}
	case "dlp":
		text := firstNonEmpty(req.Input.Text, req.Input.Content)
		res := h.scanner.ScanTextForDLP(r.Context(), text)
		if !res.Clean {
			resp.Allowed = false
			resp.Verdict = "block"
			resp.ReasonCode = string(blockreason.DLPMatch)
			for _, m := range res.Matches {
				resp.Findings = append(resp.Findings, m.PatternName)
			}
		}
	case "prompt_injection":
		text := firstNonEmpty(req.Input.Content, req.Input.Text)
		res := h.scanner.ScanResponse(r.Context(), text)
		if !res.Clean {
			resp.Allowed = false
			resp.Verdict = "block"
			resp.ReasonCode = string(blockreason.PromptInjection)
			for _, m := range res.Matches {
				resp.Findings = append(resp.Findings, m.PatternName)
			}
		}
	case "unicode":
		text := firstNonEmpty(req.Input.Content, req.Input.Text)
		for _, f := range filescan.ScanText("scan-api", text) {
			resp.Findings = append(resp.Findings, string(f.Category)+":"+f.CodePoint)
			if f.Severity == filescan.SeverityHigh {
				resp.Allowed = false
				resp.Verdict = "block"
				resp.ReasonCode = string(blockreason.PromptInjection)
			} else if resp.Allowed {
				resp.Verdict = "warn"
			}
		}
	case "control_file":
		if strings.TrimSpace(req.Input.ToolName) == "" {
			http.Error(w, "input.tool_name is required", http.StatusBadRequest)
			return
		}
		d := policy.CheckControlFileWrite(req.Input.ToolName, req.Input.Arguments, "scan_api")
		if !d.Allowed {
			resp.Allowed = false
			resp.Verdict = "block"
			resp.ReasonCode = string(d.ReasonCode)
			resp.Findings = append(resp.Findings, d.Summary)
		}
	case "tool_call":
		if strings.TrimSpace(req.Input.ToolName) == "" {
			http.Error(w, "input.tool_name is required", http.StatusBadRequest)
			return
		}
		if d := policy.CheckControlFileWrite(req.Input.ToolName, req.Input.Arguments, "scan_api"); !d.Allowed {
			resp.Allowed = false
			resp.Verdict = "block"
			resp.ReasonCode = string(d.ReasonCode)
			resp.Findings = append(resp.Findings, d.Summary)
		} else if h.toolPolicy != nil {
			pv := h.toolPolicy.Evaluate(req.Input.ToolName, req.Input.Arguments)
			d2 := pv.Decision("scan_api")
			if !d2.Allowed {
				resp.Allowed = false
				resp.Verdict = "block"
				resp.ReasonCode = string(d2.ReasonCode)
				resp.Findings = append(resp.Findings, d2.Summary)
			} else if d2.Verdict == "warn" {
				resp.Verdict = "warn"
				resp.Findings = append(resp.Findings, d2.Summary)
			}
		}
	default:
		http.Error(w, "unsupported scan kind", http.StatusBadRequest)
		return
	}

	if !resp.Allowed && resp.ReasonCode != "" {
		blockreason.New(blockreason.Reason(resp.ReasonCode), blockreason.SeverityHigh, blockreason.RetryNever).
			WithLayer("scan_api").
			WithRequestID(req.Context.RequestID).
			WriteHeaders(w.Header())
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(resp)
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) bool {
	if !h.hasToken {
		return true
	}
	peer := peerIP(r.RemoteAddr)
	now := h.now()

	h.mu.Lock()
	b, ok := h.failures[peer]
	if ok && now.Sub(b.start) < authFailWindow && b.count >= maxAuthFailures {
		h.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		http.Error(w, "rate_limited", http.StatusTooManyRequests)
		return false
	}
	h.mu.Unlock()

	authHdr := r.Header.Get("Authorization")
	rawTok, ok := strings.CutPrefix(authHdr, "Bearer ")
	if !ok || strings.TrimSpace(rawTok) == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawTok)))
	if subtle.ConstantTimeCompare(sum[:], h.tokenHash[:]) != 1 {
		h.mu.Lock()
		if len(h.failures) >= maxTrackedPeers {
			for k, fb := range h.failures {
				if now.Sub(fb.start) >= authFailWindow {
					delete(h.failures, k)
				}
			}
		}
		if len(h.failures) < maxTrackedPeers {
			if b, exists := h.failures[peer]; exists && now.Sub(b.start) < authFailWindow {
				b.count++
				h.failures[peer] = b
			} else {
				h.failures[peer] = failBucket{count: 1, start: now}
			}
		}
		h.mu.Unlock()
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	h.mu.Lock()
	delete(h.failures, peer)
	h.mu.Unlock()
	return true
}

func peerIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil && host != "" {
		return host
	}
	return remoteAddr
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// ValidateBind ensures non-loopback Scan API listeners require explicit opt-in and auth.
func ValidateBind(listen string, allowRemote bool, token string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return errors.New("invalid --listen address")
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	ip := net.ParseIP(h)
	isLoop := strings.EqualFold(h, "localhost") || (ip != nil && ip.IsLoopback())
	if !isLoop && (!allowRemote || strings.TrimSpace(token) == "") {
		return errors.New("non-loopback scan-api bind requires both --allow-remote and --token-file")
	}
	return nil
}
