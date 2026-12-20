// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package decision defines Watchman's unified structured security decision
// model and EnforcementAdapter interface shared across MCP, HTTP, CONNECT,
// WebSocket, and A2A runtime boundaries.
//
// Phase 4 enforces the complete decision lifecycle (ALLOW, WARN, BLOCK,
// REQUIRE_APPROVAL, CONTAIN, KILL_SWITCH) with deterministic precedence and
// action-context propagation across transports.
package decision

import (
	"context"
	"slices"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// Verdict represents a canonical Watchman enforcement outcome.
type Verdict string

const (
	VerdictAllow Verdict = "ALLOW"
	VerdictWarn  Verdict = "WARN"
	VerdictBlock Verdict = "BLOCK"

	// Phase 4 enforcement verdicts ordered below BLOCK -> CONTAIN -> KILL_SWITCH.
	VerdictKillSwitch      Verdict = "KILL_SWITCH"
	VerdictContain         Verdict = "CONTAIN"
	VerdictRequireApproval Verdict = "REQUIRE_APPROVAL"
)

// Metadata keys shared between protocol adapters and the Phase 4 enforcement engine.
const (
	MetaAgentID       = "agent_id"
	MetaAction        = "action"
	MetaTarget        = "target"
	MetaArgsDigest    = "args_digest"
	MetaApprovalID    = "approval_id"
	MetaApprovalToken = "approval_token"
	MetaApprover      = "approver"
	MetaContainment   = "containment_tier"
	MetaKillSource    = "kill_switch_source"
)

// EvidenceInput captures a transport-neutral security decision or control-lifecycle
// event forwarded to Phase 5 receipt and flight-recorder persistence.
type EvidenceInput struct {
	EventType string
	Category  string
	Operation string
	Target    string
	Outcome   string
	RequestID string
	Decision  Decision
}

// EvidenceRecorder persists tamper-evident security receipts for Watchman.
// Returning a non-nil error indicates durable persistence failure under an
// explicit fail_closed policy.
type EvidenceRecorder interface {
	RecordDecision(ctx context.Context, ev EvidenceInput) error
}

// ActionContext binds transport-neutral identity and action metadata into a request
// context so enforcement adapters evaluate consistent policy across HTTP,
// CONNECT, WebSocket, MCP stdio, MCP HTTP/SSE, and A2A boundaries.
type ActionContext struct {
	SessionID      string
	AgentID        string
	Transport      string
	Action         string
	Target         string
	ArgsDigest     string
	ApprovalID     string
	ApprovalToken  string
	ClientIP       string
	RawMessage     []byte
	IsNotification bool
	ExplicitAdmin  bool
}

type actionContextKey struct{}

// WithActionContext attaches ac to ctx.
func WithActionContext(ctx context.Context, ac ActionContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, actionContextKey{}, ac)
}

// ActionContextFrom retrieves ActionContext from ctx if present.
func ActionContextFrom(ctx context.Context) (ActionContext, bool) {
	if ctx == nil {
		return ActionContext{}, false
	}
	ac, ok := ctx.Value(actionContextKey{}).(ActionContext)
	return ac, ok
}

// IsKnownVerdict reports whether v is a supported enforcement verdict.
func IsKnownVerdict(v Verdict) bool {
	switch v {
	case VerdictAllow, VerdictWarn, VerdictRequireApproval, VerdictBlock, VerdictContain, VerdictKillSwitch:
		return true
	default:
		return false
	}
}

// Rank returns the numeric precedence of a Verdict (higher is stricter).
func Rank(v Verdict) int {
	return verdictRank(v)
}

func verdictRank(v Verdict) int {
	switch v {
	case VerdictAllow:
		return 0
	case VerdictWarn:
		return 1
	case VerdictRequireApproval:
		return 2
	case VerdictBlock:
		return 3
	case VerdictContain:
		return 4
	case VerdictKillSwitch:
		return 5
	default:
		return 3 // fail-closed for unknown verdicts
	}
}

// FromAction maps a config Action* constant to a unified Verdict.
func FromAction(action string) Verdict {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "", config.ActionAllow, config.ActionForward:
		return VerdictAllow
	case config.ActionWarn, config.ActionStrip, config.ActionRedact:
		return VerdictWarn
	case config.ActionAsk, config.ActionDefer, config.ActionStepUp:
		return VerdictRequireApproval
	case config.ActionBlock, config.ActionRedirect:
		return VerdictBlock
	default:
		return VerdictBlock
	}
}

// Decision captures a complete, explainable security decision ready for
// logging, wire error emission, and future containment adapters.
type Decision struct {
	Verdict         Verdict                       `json:"verdict"`
	Allowed         bool                          `json:"allowed"`
	Layer           string                        `json:"layer"`
	ReasonCode      blockreason.Reason            `json:"reason_code,omitempty"`
	Summary         string                        `json:"summary,omitempty"`
	Transport       string                        `json:"transport,omitempty"`
	SessionID       string                        `json:"session_id,omitempty"`
	PolicyHash      string                        `json:"policy_hash,omitempty"`
	Findings        []finding.Finding             `json:"findings,omitempty"`
	Guidance        []scanner.RemediationGuidance `json:"guidance,omitempty"`
	ModifiedPayload []byte                        `json:"-"`
	Metadata        map[string]string             `json:"metadata,omitempty"`
}

// Allow constructs an ALLOW Decision for the given transport and layer.
func Allow(transport, layer string) Decision {
	return Decision{
		Verdict:   VerdictAllow,
		Allowed:   true,
		Transport: transport,
		Layer:     layer,
	}
}

// Warn constructs a WARN Decision (permitted to forward, recorded in audit).
func Warn(transport, layer string, code blockreason.Reason, summary string, findings ...finding.Finding) Decision {
	return Decision{
		Verdict:    VerdictWarn,
		Allowed:    true,
		Transport:  transport,
		Layer:      layer,
		ReasonCode: code,
		Summary:    redact.SanitizeLogString(summary),
		Findings:   slices.Clone(findings),
	}
}

// Block constructs a BLOCK Decision with redacted summary and block reason code.
func Block(transport, layer string, code blockreason.Reason, summary string, findings ...finding.Finding) Decision {
	return Decision{
		Verdict:    VerdictBlock,
		Allowed:    false,
		Transport:  transport,
		Layer:      layer,
		ReasonCode: code,
		Summary:    redact.SanitizeLogString(summary),
		Findings:   slices.Clone(findings),
	}
}

// RequireApproval constructs a REQUIRE_APPROVAL Decision (denied by default
// until an explicit, valid, single-use Phase 4 approval authorization resolves it).
func RequireApproval(transport, layer, summary string, findings ...finding.Finding) Decision {
	return Decision{
		Verdict:    VerdictRequireApproval,
		Allowed:    false,
		Transport:  transport,
		Layer:      layer,
		ReasonCode: blockreason.ApprovalRequired,
		Summary:    redact.SanitizeLogString(summary),
		Findings:   slices.Clone(findings),
	}
}

// Contain constructs a CONTAIN Decision representing session or agent containment.
func Contain(transport, layer, tier, summary string, findings ...finding.Finding) Decision {
	var meta map[string]string
	if tier != "" {
		meta = map[string]string{MetaContainment: redact.SanitizeLogString(tier)}
	}
	return Decision{
		Verdict:    VerdictContain,
		Allowed:    false,
		Transport:  transport,
		Layer:      layer,
		ReasonCode: blockreason.SessionContained,
		Summary:    redact.SanitizeLogString(summary),
		Findings:   slices.Clone(findings),
		Metadata:   meta,
	}
}

// KillSwitch constructs a KILL_SWITCH Decision denying protected operations.
func KillSwitch(transport, layer, source, summary string) Decision {
	var meta map[string]string
	if source != "" {
		meta = map[string]string{MetaKillSource: redact.SanitizeLogString(source)}
	}
	return Decision{
		Verdict:    VerdictKillSwitch,
		Allowed:    false,
		Transport:  transport,
		Layer:      layer,
		ReasonCode: blockreason.KillSwitch,
		Summary:    redact.SanitizeLogString(summary),
		Metadata:   meta,
	}
}

// SetMeta sets key to val on d.Metadata cleanly.
func (d *Decision) SetMeta(key, val string) {
	if d == nil || key == "" || val == "" {
		return
	}
	if d.Metadata == nil {
		d.Metadata = make(map[string]string)
	}
	d.Metadata[key] = val
}

// Combine merges multiple stage decisions so the strictest verdict wins while
// preserving all accumulated findings, guidance, and metadata.
func Combine(decisions ...Decision) Decision {
	if len(decisions) == 0 {
		return Allow("", "")
	}
	merged := decisions[0]
	merged.Findings = slices.Clone(merged.Findings)
	merged.Guidance = slices.Clone(merged.Guidance)
	if merged.Metadata != nil {
		m := make(map[string]string, len(merged.Metadata))
		for k, v := range merged.Metadata {
			m[k] = v
		}
		merged.Metadata = m
	}

	for _, d := range decisions[1:] {
		merged.Findings = append(merged.Findings, d.Findings...)
		merged.Guidance = append(merged.Guidance, d.Guidance...)
		if d.PolicyHash != "" && merged.PolicyHash == "" {
			merged.PolicyHash = d.PolicyHash
		}
		if d.SessionID != "" && merged.SessionID == "" {
			merged.SessionID = d.SessionID
		}
		if len(d.ModifiedPayload) > 0 && len(merged.ModifiedPayload) == 0 {
			merged.ModifiedPayload = slices.Clone(d.ModifiedPayload)
		}
		for k, v := range d.Metadata {
			if merged.Metadata == nil {
				merged.Metadata = make(map[string]string)
			}
			merged.Metadata[k] = v
		}
		if verdictRank(d.Verdict) > verdictRank(merged.Verdict) {
			merged.Verdict = d.Verdict
			merged.Allowed = d.Allowed
			if d.Layer != "" {
				merged.Layer = d.Layer
			}
			if d.ReasonCode != "" {
				merged.ReasonCode = d.ReasonCode
			}
			if d.Summary != "" {
				merged.Summary = d.Summary
			}
		} else if !d.Allowed {
			merged.Allowed = false
		}
	}
	if !IsKnownVerdict(merged.Verdict) {
		merged.Verdict = VerdictBlock
		merged.Allowed = false
		if merged.ReasonCode == "" {
			merged.ReasonCode = blockreason.InternalError
		}
		if merged.Summary == "" {
			merged.Summary = "unsupported enforcement verdict failed closed"
		}
	}
	if merged.Verdict == VerdictAllow || merged.Verdict == VerdictWarn {
		merged.Allowed = true
		for _, d := range decisions {
			if !d.Allowed {
				merged.Allowed = false
				merged.Verdict = VerdictBlock
				if merged.ReasonCode == "" {
					merged.ReasonCode = blockreason.InternalError
				}
				if merged.Summary == "" {
					merged.Summary = "contradictory non-allowed decision failed closed"
				}
				break
			}
		}
	}
	if merged.Verdict != VerdictAllow && merged.Verdict != VerdictWarn {
		merged.Allowed = false
	}
	return merged
}

// BlockInfo converts Decision into bounded wire-safe blockreason.Info.
func (d Decision) BlockInfo(requestID string) blockreason.Info {
	sev := blockreason.SeverityHigh
	for _, f := range d.Findings {
		if f.Severity == config.SeverityCritical {
			sev = blockreason.SeverityCritical
			break
		}
		if f.Severity != "" {
			sev = blockreason.ParseSeverity(f.Severity)
		}
	}
	retry := blockreason.RetryNever
	switch d.ReasonCode {
	case blockreason.RateLimit, blockreason.DataBudget, blockreason.WSCapacityExceeded, blockreason.ResponseIncomplete:
		retry = blockreason.RetryLater
	case blockreason.BadRequest, blockreason.MCPParseError, blockreason.UnsupportedEncoding, blockreason.RequestBodyInspectionLimit, blockreason.ApprovalExpired:
		retry = blockreason.RetryModified
	}
	code := d.ReasonCode
	if code == "" {
		code = blockreason.InternalError
	}
	return blockreason.New(code, sev, retry).WithLayer(d.Layer).WithRequestID(requestID)
}

// FromScannerResult converts a Phase 2 URL scanner.Result into a structured Decision.
func FromScannerResult(res scanner.Result, targetURL, transport string) Decision {
	sanitizedURL := redact.URL(targetURL)
	findings := res.Findings(sanitizedURL)
	var guidance []scanner.RemediationGuidance
	if res.Scanner != "" {
		guidance = append(guidance, scanner.GuidanceForResult(res.Scanner, res.Reason))
	}
	if res.Allowed {
		if len(res.WarnMatches) > 0 {
			msgs := make([]string, 0, len(res.WarnMatches))
			for _, w := range res.WarnMatches {
				if w.PatternName != "" {
					msgs = append(msgs, w.PatternName)
				}
			}
			layer := res.Scanner
			if layer == "" {
				layer = scanner.ScannerDLP
			}
			return Decision{
				Verdict:    VerdictWarn,
				Allowed:    true,
				Transport:  transport,
				Layer:      layer,
				ReasonCode: ReasonForURLScanner(layer, res.Reason),
				Summary:    redact.SanitizeLogString(strings.Join(msgs, "; ")),
				Findings:   findings,
				Guidance:   guidance,
			}
		}
		return Allow(transport, res.Scanner)
	}
	return Decision{
		Verdict:    VerdictBlock,
		Allowed:    false,
		Transport:  transport,
		Layer:      res.Scanner,
		ReasonCode: ReasonForURLScanner(res.Scanner, res.Reason),
		Summary:    redact.SanitizeLogString(res.Reason),
		Findings:   findings,
		Guidance:   guidance,
	}
}

// FromTextDLP converts a Phase 2 TextDLPResult into a Decision using the configured action.
func FromTextDLP(res scanner.TextDLPResult, scannerName, location, transport, configuredAction string) Decision {
	if res.Clean && !res.InspectionIncomplete {
		return Allow(transport, scannerName)
	}
	findings := res.Findings(scannerName, location)
	action := configuredAction
	if res.InspectionIncomplete || hasImmutableDLPMatch(res.Matches) {
		action = config.ActionBlock
	}
	if res.InspectionIncomplete {
		return Block(transport, scannerName, blockreason.RequestBodyInspectionLimit, "DLP inspection incomplete", findings...)
	}
	verdict := FromAction(action)
	if verdict == VerdictAllow {
		return Allow(transport, scannerName)
	}
	reason := "DLP match detected"
	if len(res.Matches) > 0 {
		reason = "DLP match: " + res.Matches[0].PatternName
	}
	switch verdict {
	case VerdictWarn:
		return Warn(transport, scannerName, blockreason.DLPMatch, reason, findings...)
	case VerdictRequireApproval:
		return RequireApproval(transport, scannerName, reason, findings...)
	default:
		return Block(transport, scannerName, blockreason.DLPMatch, reason, findings...)
	}
}

func hasImmutableDLPMatch(matches []scanner.TextDLPMatch) bool {
	for _, m := range matches {
		if m.Immutable || m.Action == config.ActionBlock {
			return true
		}
	}
	return false
}

const scannerResponseLayer = "response_scanning"

// FromResponseScan converts a Phase 2 ResponseScanResult into a Decision using
// defaultAction (usually from config.ResponseScanning.Action).
func FromResponseScan(res scanner.ResponseScanResult, defaultAction, location, transport string) Decision {
	if res.Clean && !res.InspectionIncomplete && len(res.WarnedMatches) == 0 {
		return Allow(transport, scannerResponseLayer)
	}
	findings := res.Findings(location)
	if res.Failed() || res.InspectionIncomplete {
		summary := res.ScanError
		if summary == "" {
			summary = "response injection scan incomplete"
		}
		return Block(transport, scannerResponseLayer, blockreason.PromptInjection, summary, findings...)
	}
	action := effectiveResponseAction(res, defaultAction)
	switch action {
	case config.ActionBlock:
		summary := "prompt injection detected in response"
		if len(res.Matches) > 0 {
			summary = "prompt injection matched: " + res.Matches[0].PatternName
		}
		return Block(transport, scannerResponseLayer, blockreason.PromptInjection, summary, findings...)
	case config.ActionStrip:
		d := Warn(transport, scannerResponseLayer, blockreason.PromptInjection, "malicious response content stripped", findings...)
		if res.TransformedContent != "" {
			d.ModifiedPayload = []byte(res.TransformedContent)
		}
		return d
	case config.ActionWarn:
		return Warn(transport, scannerResponseLayer, blockreason.PromptInjection, "prompt injection warning in response", findings...)
	case config.ActionAsk, config.ActionDefer:
		return RequireApproval(transport, scannerResponseLayer, "response requires approval due to prompt injection finding", findings...)
	default:
		// Unknown response actions fail closed.
		return Block(transport, scannerResponseLayer, blockreason.PromptInjection, "unknown response action failed closed", findings...)
	}
}

func effectiveResponseAction(res scanner.ResponseScanResult, fallback string) string {
	best := fallback
	for _, m := range res.Matches {
		if m.Immutable || m.Action == config.ActionBlock {
			return config.ActionBlock
		}
		if m.Action != "" && best == "" {
			best = m.Action
		} else if m.Action == config.ActionStrip && best == config.ActionWarn {
			best = config.ActionStrip
		}
	}
	if len(res.Matches) == 0 && len(res.WarnedMatches) > 0 {
		return config.ActionWarn
	}
	if best == "" {
		return config.ActionWarn
	}
	return best
}

// ReasonForURLScanner maps Phase 2 URL scanner names to bounded blockreason codes.
func ReasonForURLScanner(scannerName, reason string) blockreason.Reason {
	switch scannerName {
	case scanner.ScannerScheme:
		return blockreason.SchemeBlocked
	case scanner.ScannerBlocklist:
		return blockreason.DomainBlocklist
	case scanner.ScannerAllowlist:
		return blockreason.AllowlistDenied
	case scanner.ScannerSSRFMetadata:
		return blockreason.SSRFMetadata
	case scanner.ScannerSSRF:
		if strings.Contains(strings.ToLower(reason), "rebind") {
			return blockreason.SSRFDNSRebind
		}
		return blockreason.SSRFPrivateIP
	case scanner.ScannerSubdomainEntropy:
		return blockreason.SubdomainEntropy
	case scanner.ScannerEntropy:
		lower := strings.ToLower(reason)
		if strings.Contains(lower, "subdomain") {
			return blockreason.SubdomainEntropy
		}
		if strings.Contains(lower, "path") {
			return blockreason.PathEntropy
		}
		return blockreason.QueryEntropy
	case scanner.ScannerLength:
		return blockreason.URLLength
	case scanner.ScannerCRLF:
		return blockreason.CRLFInjection
	case scanner.ScannerPathTraversal:
		return blockreason.PathTraversal
	case scanner.ScannerRateLimit:
		return blockreason.RateLimit
	case scanner.ScannerDataBudget:
		return blockreason.DataBudget
	case scanner.ScannerDLP:
		return blockreason.DLPMatch
	default:
		return blockreason.BadRequest
	}
}

// EnforcementAdapter mediates how a Decision is enforced at a transport
// boundary. Phase 4 replaces or wraps this adapter for containment/kill-switch
// without modifying MCP, HTTP, or WebSocket parsers.
type EnforcementAdapter interface {
	Apply(ctx context.Context, d Decision) (Decision, error)
}

// BoundaryAdapter is Watchman's default Phase 3 EnforcementAdapter.
type BoundaryAdapter struct {
	Enforce *bool
}

// Apply evaluates the Phase 3 enforcement contract for d.
func (a BoundaryAdapter) Apply(ctx context.Context, d Decision) (Decision, error) {
	if ctx != nil && ctx.Err() != nil {
		return Block(d.Transport, d.Layer, blockreason.InternalError, "request context cancelled"), ctx.Err()
	}
	immutable := false
	for _, f := range d.Findings {
		if f.Immutable {
			immutable = true
			break
		}
	}
	if d.Verdict == VerdictKillSwitch || d.Verdict == VerdictContain || d.Verdict == VerdictRequireApproval {
		d.Allowed = false
		return d, nil
	}
	if !IsKnownVerdict(d.Verdict) {
		d.Verdict = VerdictBlock
		d.Allowed = false
		if d.ReasonCode == "" {
			d.ReasonCode = blockreason.InternalError
		}
		if d.Summary == "" {
			d.Summary = "unsupported enforcement verdict failed closed"
		}
		return d, nil
	}
	if a.Enforce != nil && !*a.Enforce && d.Verdict == VerdictBlock && !immutable &&
		d.ReasonCode != blockreason.SSRFMetadata &&
		d.ReasonCode != blockreason.SSRFDNSRebind &&
		d.ReasonCode != blockreason.MCPParseError &&
		d.ReasonCode != blockreason.ApprovalReplay &&
		d.ReasonCode != blockreason.ApprovalExpired &&
		d.ReasonCode != blockreason.ApprovalMismatch {
		d.Verdict = VerdictWarn
		d.Allowed = true
	}
	return d, nil
}
