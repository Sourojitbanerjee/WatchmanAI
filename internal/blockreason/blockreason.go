// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package blockreason provides Watchman's canonical machine-readable block
// reason codes and HTTP header / WebSocket close payload emitters.
//
// Privacy guarantee: headers emitted by this package only accept fixed-vocabulary
// codes and sanitized opaque request IDs, preventing raw secret material, DLP
// pattern names, or session secrets from leaking onto wire error responses.
package blockreason

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

// HTTP response headers emitted on Watchman mediation blocks.
const (
	HeaderReason    = "X-Watchman-Block-Reason"
	HeaderVersion   = "X-Watchman-Block-Reason-Version"
	HeaderSeverity  = "X-Watchman-Block-Reason-Severity"
	HeaderRetry     = "X-Watchman-Block-Reason-Retry"
	HeaderLayer     = "X-Watchman-Block-Reason-Layer"
	HeaderRequestID = "X-Watchman-Request-ID"

	// SchemaVersion increments only on breaking schema changes.
	SchemaVersion = "1"
)

// Reason is a bounded machine-readable block-reason code.
type Reason string

const (
	// Network / egress layer.
	SchemeBlocked         Reason = "scheme_blocked"
	DomainBlocklist       Reason = "domain_blocklist"
	AllowlistDenied       Reason = "allowlist_denied"
	SSRFPrivateIP         Reason = "ssrf_private_ip"
	SSRFMetadata          Reason = "ssrf_metadata"
	SSRFDNSRebind         Reason = "ssrf_dns_rebind"
	PathEntropy           Reason = "path_entropy"
	QueryEntropy          Reason = "query_entropy"
	SubdomainEntropy      Reason = "subdomain_entropy"
	URLLength             Reason = "url_length"
	CRLFInjection         Reason = "crlf_injection"
	PathTraversal         Reason = "path_traversal"
	RateLimit             Reason = "rate_limit"
	DataBudget            Reason = "data_budget"
	ResponseSize          Reason = "response_size"
	ResponseIncomplete    Reason = "response_incomplete"
	ConnectPortNotAllowed Reason = "connect_port_not_allowed"
	EgressProxyFailed     Reason = "egress_proxy_failed"
	SNIMismatch           Reason = "sni_mismatch"
	TLSHandshakeFailed    Reason = "tls_handshake_failed"
	TLSValidationFailed   Reason = "tls_validation_failed"
	BadRequest            Reason = "bad_request"
	UnsupportedEncoding   Reason = "unsupported_encoding"

	// Content / payload layer.
	DLPMatch                   Reason = "dlp_match"
	ContentEntropy             Reason = "content_entropy"
	RequestBodyInspectionLimit Reason = "request_body_inspection_limit"
	PromptInjection            Reason = "prompt_injection"
	MediaPolicy                Reason = "media_policy"
	BrowserShield              Reason = "browser_shield"
	RequestPolicy              Reason = "request_policy"

	// WebSocket layer.
	WSBinaryBlocked    Reason = "ws_binary_blocked"
	WSFrameTooLarge    Reason = "ws_frame_too_large"
	WSCapacityExceeded Reason = "ws_capacity_exceeded"

	// MCP / tool / A2A layer.
	MCPInputBlocked          Reason = "mcp_input_blocked"
	ToolPoisoning            Reason = "tool_poisoning"
	ToolDrift                Reason = "tool_drift"
	ToolPolicyDeny           Reason = "tool_policy_deny"
	ToolChainBlocked         Reason = "tool_chain_blocked"
	MCPSessionBinding        Reason = "mcp_session_binding"
	MCPParseError            Reason = "mcp_parse_error"
	MCPMethodDenied          Reason = "mcp_method_denied"
	ApprovalRequired         Reason = "approval_required"
	ApprovalExpired          Reason = "approval_expired"
	ApprovalReplay           Reason = "approval_replay"
	ApprovalMismatch         Reason = "approval_mismatch"
	KillSwitch               Reason = "kill_switch"
	SessionContained         Reason = "session_contained"
	ProcessIsolation         Reason = "process_isolation"
	SandboxConfinementFailed Reason = "sandbox_confinement_failed"
	BudgetExceeded           Reason = "budget_exceeded"
	LoopCircuitBreaker       Reason = "loop_circuit_breaker"
	ContractViolation        Reason = "contract_violation"
	A2ABlocked               Reason = "a2a_blocked"
	A2ACardDrift             Reason = "a2a_card_drift"
	EvidenceFailure          Reason = "evidence_failure"
	InternalError            Reason = "internal_error"
)

// Severity classifies a block impact.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Retry gives callers a machine-readable hint about retry behavior.
type Retry string

const (
	RetryNever    Retry = "never"
	RetryModified Retry = "with_modification"
	RetryLater    Retry = "later"
)

var validReasons = map[Reason]struct{}{
	SchemeBlocked:              {},
	DomainBlocklist:            {},
	AllowlistDenied:            {},
	SSRFPrivateIP:              {},
	SSRFMetadata:               {},
	SSRFDNSRebind:              {},
	PathEntropy:                {},
	QueryEntropy:               {},
	SubdomainEntropy:           {},
	URLLength:                  {},
	CRLFInjection:              {},
	PathTraversal:              {},
	RateLimit:                  {},
	DataBudget:                 {},
	ResponseSize:               {},
	ResponseIncomplete:         {},
	ConnectPortNotAllowed:      {},
	EgressProxyFailed:          {},
	SNIMismatch:                {},
	TLSHandshakeFailed:         {},
	TLSValidationFailed:        {},
	BadRequest:                 {},
	UnsupportedEncoding:        {},
	DLPMatch:                   {},
	ContentEntropy:             {},
	RequestBodyInspectionLimit: {},
	PromptInjection:            {},
	MediaPolicy:                {},
	BrowserShield:              {},
	RequestPolicy:              {},
	WSBinaryBlocked:            {},
	WSFrameTooLarge:            {},
	WSCapacityExceeded:         {},
	MCPInputBlocked:            {},
	ToolPoisoning:              {},
	ToolDrift:                  {},
	ToolPolicyDeny:             {},
	ToolChainBlocked:           {},
	MCPSessionBinding:          {},
	MCPParseError:              {},
	MCPMethodDenied:            {},
	ApprovalRequired:           {},
	ApprovalExpired:            {},
	ApprovalReplay:             {},
	ApprovalMismatch:           {},
	KillSwitch:                 {},
	SessionContained:           {},
	ProcessIsolation:           {},
	SandboxConfinementFailed:   {},
	BudgetExceeded:             {},
	LoopCircuitBreaker:         {},
	ContractViolation:          {},
	A2ABlocked:                 {},
	A2ACardDrift:               {},
	EvidenceFailure:            {},
	InternalError:              {},
}

var (
	layerRe     = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// Info captures validated block metadata safe for HTTP headers and JSON responses.
type Info struct {
	Reason    Reason   `json:"reason"`
	Version   string   `json:"version"`
	Severity  Severity `json:"severity"`
	Retry     Retry    `json:"retry"`
	Layer     string   `json:"layer,omitempty"`
	RequestID string   `json:"request_id,omitempty"`
}

// New constructs a validated Info value. Invalid reasons or severities fail
// closed by falling back to safe fixed defaults rather than reflecting untrusted input.
func New(reason Reason, severity Severity, retry Retry) Info {
	if _, ok := validReasons[reason]; !ok {
		reason = InternalError
	}
	switch severity {
	case SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
	default:
		severity = SeverityHigh
	}
	switch retry {
	case RetryNever, RetryModified, RetryLater:
	default:
		retry = RetryNever
	}
	return Info{
		Reason:   reason,
		Version:  SchemaVersion,
		Severity: severity,
		Retry:    retry,
	}
}

// ParseSeverity maps arbitrary severity text to a bounded Severity constant.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low", "info":
		return SeverityLow
	default:
		return SeverityHigh
	}
}

// WithLayer attaches a bounded ASCII snake_case layer label if valid.
func (i Info) WithLayer(layer string) Info {
	normalized := strings.ToLower(strings.TrimSpace(layer))
	if layerRe.MatchString(normalized) {
		i.Layer = normalized
	}
	return i
}

// WithRequestID attaches an opaque alphanumeric request ID if valid.
func (i Info) WithRequestID(requestID string) Info {
	trimmed := strings.TrimSpace(requestID)
	if requestIDRe.MatchString(trimmed) {
		i.RequestID = trimmed
	}
	return i
}

// Validate checks that Info strictly obeys the bounded privacy vocabulary.
func (i Info) Validate() error {
	if _, ok := validReasons[i.Reason]; !ok {
		return fmt.Errorf("invalid block reason %q", i.Reason)
	}
	if i.Version != SchemaVersion {
		return fmt.Errorf("invalid schema version %q", i.Version)
	}
	switch i.Severity {
	case SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
	default:
		return fmt.Errorf("invalid severity %q", i.Severity)
	}
	switch i.Retry {
	case RetryNever, RetryModified, RetryLater:
	default:
		return fmt.Errorf("invalid retry hint %q", i.Retry)
	}
	if i.Layer != "" && !layerRe.MatchString(i.Layer) {
		return errors.New("invalid layer label")
	}
	if i.RequestID != "" && !requestIDRe.MatchString(i.RequestID) {
		return errors.New("invalid request ID")
	}
	return nil
}

// WriteHeaders populates X-Watchman-Block-Reason* headers on h.
func (i Info) WriteHeaders(h http.Header) {
	if h == nil {
		return
	}
	validated := New(i.Reason, i.Severity, i.Retry)
	validated = validated.WithLayer(i.Layer).WithRequestID(i.RequestID)
	h.Set(HeaderReason, string(validated.Reason))
	h.Set(HeaderVersion, validated.Version)
	h.Set(HeaderSeverity, string(validated.Severity))
	h.Set(HeaderRetry, string(validated.Retry))
	if validated.Layer != "" {
		h.Set(HeaderLayer, validated.Layer)
	}
	if validated.RequestID != "" {
		h.Set(HeaderRequestID, validated.RequestID)
	}
}

// WriteJSONError writes standardized Watchman block headers and a clean JSON error body.
func WriteJSONError(w http.ResponseWriter, info Info, status int, message string) {
	if w == nil {
		return
	}
	info.WriteHeaders(w.Header())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if status < 400 {
		status = http.StatusForbidden
	}
	w.WriteHeader(status)
	body := struct {
		Error   string `json:"error"`
		Blocked bool   `json:"blocked"`
		Reason  Reason `json:"reason"`
		Layer   string `json:"layer,omitempty"`
	}{
		Error:   sanitizeMessage(message),
		Blocked: true,
		Reason:  New(info.Reason, info.Severity, info.Retry).Reason,
		Layer:   info.WithLayer(info.Layer).Layer,
	}
	_ = json.NewEncoder(w).Encode(body)
}

// WSCloseReason returns a valid RFC 6455 close reason (UTF-8, <= 123 bytes)
// containing only the bounded Watchman reason code.
func (i Info) WSCloseReason() string {
	validated := New(i.Reason, i.Severity, i.Retry)
	s := "watchman: " + string(validated.Reason)
	if len(s) > 123 {
		s = s[:123]
	}
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func sanitizeMessage(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || (r >= 0 && r < 0x20 && r != '\t') || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "blocked by watchman security policy"
	}
	return out
}
