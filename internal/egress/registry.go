// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package egress maintains Watchman's auditable network egress path registry
// and coverage checker. The registry records what enforcement is actually
// wired for each mediated or unmediated network path; it never infers
// enforcement merely from passing through the proxy.
package egress

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Classification is the verified enforcement status of a network path.
type Classification string

const (
	FullyEnforced     Classification = "FULLY_ENFORCED"
	PartiallyEnforced Classification = "PARTIALLY_ENFORCED"
	ObservedOnly      Classification = "OBSERVED_ONLY"
	Unprotected       Classification = "UNPROTECTED"
	Unsupported       Classification = "UNSUPPORTED"
	NotApplicable     Classification = "NOT_APPLICABLE"
)

// Scope identifies what kind of traffic and policy contract applies to a path.
type Scope string

const (
	ScopeAgentNetwork Scope = "agent_network"
	ScopeAgentLocal   Scope = "agent_local"
	ScopeControlPlane Scope = "control_plane"
	ScopeProcess      Scope = "process"
)

// Control names one enforcement property tracked for every path.
type Control string

const (
	ControlObserved                 Control = "observed"
	ControlDestinationPolicy        Control = "destination_policy"
	ControlDetection                Control = "detection"
	ControlPromptInjection          Control = "prompt_injection"
	ControlSecretDLP                Control = "secret_dlp"
	ControlDecisionEnforcement      Control = "decision_enforcement"
	ControlEvidence                 Control = "evidence"
	ControlSessionIsolation         Control = "session_isolation"
	ControlLifecycle                Control = "lifecycle"
	ControlRedirectSafety           Control = "redirect_safety"
	ControlTLSVerification          Control = "tls_verification"
	ControlStreamBoundaryInspection Control = "stream_boundary_inspection"
)

var allControls = []Control{
	ControlObserved,
	ControlDestinationPolicy,
	ControlDetection,
	ControlPromptInjection,
	ControlSecretDLP,
	ControlDecisionEnforcement,
	ControlEvidence,
	ControlSessionIsolation,
	ControlLifecycle,
	ControlRedirectSafety,
	ControlTLSVerification,
	ControlStreamBoundaryInspection,
}

// Controls records which enforcement properties are actually applied.
// False values on controls required by the path's scope are missing controls;
// controls that do not apply are listed in Path.NotApplicable.
type Controls struct {
	Observed                 bool `json:"observed"`
	DestinationPolicy        bool `json:"destination_policy"`
	Detection                bool `json:"detection"`
	PromptInjection          bool `json:"prompt_injection"`
	SecretDLP                bool `json:"secret_dlp"`
	DecisionEnforcement      bool `json:"decision_enforcement"`
	Evidence                 bool `json:"evidence"`
	SessionIsolation         bool `json:"session_isolation"`
	Lifecycle                bool `json:"lifecycle"`
	RedirectSafety           bool `json:"redirect_safety"`
	TLSVerification          bool `json:"tls_verification"`
	StreamBoundaryInspection bool `json:"stream_boundary_inspection"`
}

// Capabilities declares path properties that make a control required.
type Capabilities struct {
	TLS       bool `json:"tls"`
	Redirects bool `json:"redirects"`
	Stream    bool `json:"stream"`
}

// Path is one registered network path. IDs are stable identifiers used in
// reports, findings, and tests.
type Path struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	Transport         string         `json:"transport"`
	Protocol          string         `json:"protocol"`
	Direction         string         `json:"direction"`
	Scope             Scope          `json:"scope"`
	Classification    Classification `json:"classification"`
	Components        []string       `json:"enforcement_components,omitempty"`
	CodePaths         []string       `json:"code_paths,omitempty"`
	Group             string         `json:"group,omitempty"`
	Capabilities      Capabilities   `json:"capabilities"`
	Controls          Controls       `json:"controls"`
	NotApplicable     []Control      `json:"not_applicable,omitempty"`
	Notes             string         `json:"notes,omitempty"`
	UnsupportedReason string         `json:"unsupported_reason,omitempty"`
	ExclusionReason   string         `json:"exclusion_reason,omitempty"`
}

func (c Controls) applied(ctrl Control) bool {
	switch ctrl {
	case ControlObserved:
		return c.Observed
	case ControlDestinationPolicy:
		return c.DestinationPolicy
	case ControlDetection:
		return c.Detection
	case ControlPromptInjection:
		return c.PromptInjection
	case ControlSecretDLP:
		return c.SecretDLP
	case ControlDecisionEnforcement:
		return c.DecisionEnforcement
	case ControlEvidence:
		return c.Evidence
	case ControlSessionIsolation:
		return c.SessionIsolation
	case ControlLifecycle:
		return c.Lifecycle
	case ControlRedirectSafety:
		return c.RedirectSafety
	case ControlTLSVerification:
		return c.TLSVerification
	case ControlStreamBoundaryInspection:
		return c.StreamBoundaryInspection
	default:
		return false
	}
}

func containsControl(list []Control, want Control) bool {
	for _, c := range list {
		if c == want {
			return true
		}
	}
	return false
}

func isKnownControl(c Control) bool {
	for _, known := range allControls {
		if c == known {
			return true
		}
	}
	return false
}

func isKnownScope(s Scope) bool {
	switch s {
	case ScopeAgentNetwork, ScopeAgentLocal, ScopeControlPlane, ScopeProcess:
		return true
	default:
		return false
	}
}

func isKnownClassification(c Classification) bool {
	switch c {
	case FullyEnforced, PartiallyEnforced, ObservedOnly, Unprotected, Unsupported, NotApplicable:
		return true
	default:
		return false
	}
}

// requiredControls returns the controls required for p's scope and
// capabilities. ControlRedirectSafety, ControlTLSVerification, and
// ControlStreamBoundaryInspection are required only when the corresponding
// capability is true.
func requiredControls(p Path) []Control {
	required := map[Control]bool{ControlObserved: true}
	switch p.Scope {
	case ScopeAgentNetwork:
		required[ControlDestinationPolicy] = true
		required[ControlDetection] = true
		required[ControlPromptInjection] = true
		required[ControlSecretDLP] = true
		required[ControlDecisionEnforcement] = true
		required[ControlEvidence] = true
		required[ControlSessionIsolation] = true
		required[ControlLifecycle] = true
	case ScopeAgentLocal:
		required[ControlDetection] = true
		required[ControlPromptInjection] = true
		required[ControlSecretDLP] = true
		required[ControlDecisionEnforcement] = true
		required[ControlEvidence] = true
		required[ControlSessionIsolation] = true
		required[ControlLifecycle] = true
	case ScopeControlPlane:
		required[ControlDestinationPolicy] = true
		required[ControlLifecycle] = true
	case ScopeProcess:
		required[ControlDestinationPolicy] = true
		required[ControlDetection] = true
		required[ControlPromptInjection] = true
		required[ControlSecretDLP] = true
		required[ControlDecisionEnforcement] = true
		required[ControlEvidence] = true
		required[ControlSessionIsolation] = true
		required[ControlLifecycle] = true
	}
	if p.Capabilities.TLS {
		required[ControlTLSVerification] = true
	}
	if p.Capabilities.Redirects {
		required[ControlRedirectSafety] = true
	}
	if p.Capabilities.Stream {
		required[ControlStreamBoundaryInspection] = true
	}
	out := make([]Control, 0, len(required))
	for _, c := range allControls {
		if required[c] {
			out = append(out, c)
		}
	}
	return out
}

// MissingControls returns the required controls that are not applied,
// in deterministic order.
func (p Path) MissingControls() []Control {
	if p.Classification == NotApplicable {
		return nil
	}
	required := requiredControls(p)
	missing := make([]Control, 0, len(required))
	for _, c := range required {
		if !p.Controls.applied(c) {
			missing = append(missing, c)
		}
	}
	return missing
}

func nonApplicableControls(p Path) []Control {
	if p.Classification == NotApplicable {
		out := make([]Control, len(allControls))
		copy(out, allControls)
		return out
	}
	req := map[Control]bool{}
	for _, c := range requiredControls(p) {
		req[c] = true
	}
	out := make([]Control, 0, len(allControls))
	for _, c := range allControls {
		if !req[c] {
			out = append(out, c)
		}
	}
	return out
}

// Registry holds explicitly registered network paths. It rejects duplicate
// identifiers and inconsistent enforcement claims at registration time.
type Registry struct {
	paths map[string]Path
}

// New creates an empty registry.
func New() *Registry {
	return &Registry{paths: make(map[string]Path)}
}

func clonePath(p Path) Path {
	p.Components = append([]string(nil), p.Components...)
	p.CodePaths = append([]string(nil), p.CodePaths...)
	p.NotApplicable = append([]Control(nil), p.NotApplicable...)
	return p
}

// Register validates and adds a path. Unknown fields, duplicate IDs, and paths
// whose classification contradicts their control metadata are rejected.
func (r *Registry) Register(p Path) error {
	if r == nil {
		return fmt.Errorf("egress: nil registry")
	}
	p = clonePath(p)
	if err := validatePath(p); err != nil {
		return err
	}
	if _, exists := r.paths[p.ID]; exists {
		return fmt.Errorf("egress: duplicate path identifier %q", p.ID)
	}
	r.paths[p.ID] = p
	return nil
}

// Get returns a defensive copy of the path with id.
func (r *Registry) Get(id string) (Path, bool) {
	if r == nil {
		return Path{}, false
	}
	p, ok := r.paths[id]
	if !ok {
		return Path{}, false
	}
	return clonePath(p), true
}

// Entries returns all paths sorted by stable ID. Output is deterministic.
func (r *Registry) Entries() []Path {
	if r == nil {
		return nil
	}
	out := make([]Path, 0, len(r.paths))
	for _, p := range r.paths {
		out = append(out, clonePath(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Validate re-validates every registered path and reports deterministic errors.
func (r *Registry) Validate() error {
	if r == nil {
		return fmt.Errorf("egress: nil registry")
	}
	entries := r.Entries()
	for _, p := range entries {
		if err := validatePath(p); err != nil {
			return err
		}
	}
	return nil
}

func validID(id string) bool {
	if id == "" {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return id[0] >= 'a' && id[0] <= 'z' || id[0] >= '0' && id[0] <= '9'
}

func validatePath(p Path) error {
	if !validID(p.ID) {
		return fmt.Errorf("egress: invalid or empty path identifier %q", p.ID)
	}
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("egress: path %q: name is required", p.ID)
	}
	if strings.TrimSpace(p.Transport) == "" || strings.TrimSpace(p.Protocol) == "" {
		return fmt.Errorf("egress: path %q: transport and protocol are required", p.ID)
	}
	if strings.TrimSpace(p.Direction) == "" {
		return fmt.Errorf("egress: path %q: direction is required", p.ID)
	}
	if !isKnownScope(p.Scope) {
		return fmt.Errorf("egress: path %q: invalid scope %q", p.ID, p.Scope)
	}
	if !isKnownClassification(p.Classification) {
		return fmt.Errorf("egress: path %q: invalid classification %q", p.ID, p.Classification)
	}
	seenNA := map[Control]bool{}
	for _, c := range p.NotApplicable {
		if !isKnownControl(c) {
			return fmt.Errorf("egress: path %q: unknown not_applicable control %q", p.ID, c)
		}
		if seenNA[c] {
			return fmt.Errorf("egress: path %q: duplicate not_applicable control %q", p.ID, c)
		}
		seenNA[c] = true
		if p.Controls.applied(c) {
			return fmt.Errorf("egress: path %q: control %q cannot be both applied and not_applicable", p.ID, c)
		}
	}

	if p.Classification == NotApplicable {
		if strings.TrimSpace(p.ExclusionReason) == "" || strings.TrimSpace(p.Notes) == "" {
			return fmt.Errorf("egress: path %q: NOT_APPLICABLE requires exclusion_reason and notes", p.ID)
		}
		for _, c := range allControls {
			if p.Controls.applied(c) {
				return fmt.Errorf("egress: path %q: NOT_APPLICABLE path cannot apply control %q", p.ID, c)
			}
			if !seenNA[c] {
				return fmt.Errorf("egress: path %q: NOT_APPLICABLE path must mark control %q not_applicable", p.ID, c)
			}
		}
		return nil
	}

	reqSet := map[Control]bool{}
	for _, c := range requiredControls(p) {
		reqSet[c] = true
		if seenNA[c] {
			return fmt.Errorf("egress: path %q: required control %q cannot be not_applicable", p.ID, c)
		}
	}
	for _, c := range allControls {
		if !reqSet[c] && p.Controls.applied(c) {
			return fmt.Errorf("egress: path %q: control %q is not required for scope/capabilities and cannot claim to be applied", p.ID, c)
		}
	}

	missing := p.MissingControls()
	switch p.Classification {
	case FullyEnforced:
		if len(missing) != 0 {
			return fmt.Errorf("egress: path %q: FULLY_ENFORCED has missing required controls %s", p.ID, formatControls(missing))
		}
		if len(p.Components) == 0 {
			return fmt.Errorf("egress: path %q: FULLY_ENFORCED requires enforcement components", p.ID)
		}
	case PartiallyEnforced:
		if len(missing) == 0 {
			return fmt.Errorf("egress: path %q: PARTIALLY_ENFORCED requires at least one missing required control", p.ID)
		}
		if len(p.Components) == 0 {
			return fmt.Errorf("egress: path %q: PARTIALLY_ENFORCED requires enforcement components", p.ID)
		}
		if strings.TrimSpace(p.Notes) == "" {
			return fmt.Errorf("egress: path %q: PARTIALLY_ENFORCED requires notes describing the gap", p.ID)
		}
		appliedAny := false
		for _, c := range requiredControls(p) {
			if p.Controls.applied(c) {
				appliedAny = true
				break
			}
		}
		if !appliedAny {
			return fmt.Errorf("egress: path %q: PARTIALLY_ENFORCED has no applied controls; use UNPROTECTED/UNSUPPORTED or add enforcement metadata", p.ID)
		}
	case ObservedOnly:
		if !p.Controls.Observed {
			return fmt.Errorf("egress: path %q: OBSERVED_ONLY requires observed=true", p.ID)
		}
		if p.Controls.DecisionEnforcement || p.Controls.Detection || p.Controls.PromptInjection || p.Controls.SecretDLP {
			return fmt.Errorf("egress: path %q: OBSERVED_ONLY cannot claim detection or decision enforcement", p.ID)
		}
		if len(p.Components) == 0 || strings.TrimSpace(p.Notes) == "" {
			return fmt.Errorf("egress: path %q: OBSERVED_ONLY requires components and notes", p.ID)
		}
	case Unprotected:
		if len(missing) == 0 {
			return fmt.Errorf("egress: path %q: UNPROTECTED path must have missing required controls", p.ID)
		}
		if err := rejectProtectionClaims(p); err != nil {
			return err
		}
		if strings.TrimSpace(p.Notes) == "" {
			return fmt.Errorf("egress: path %q: UNPROTECTED requires notes", p.ID)
		}
	case Unsupported:
		if len(missing) == 0 {
			return fmt.Errorf("egress: path %q: UNSUPPORTED path must have missing required controls", p.ID)
		}
		if err := rejectProtectionClaims(p); err != nil {
			return err
		}
		if strings.TrimSpace(p.UnsupportedReason) == "" || strings.TrimSpace(p.Notes) == "" {
			return fmt.Errorf("egress: path %q: UNSUPPORTED requires unsupported_reason and notes", p.ID)
		}
	}
	return nil
}

func rejectProtectionClaims(p Path) error {
	if p.Controls.Observed {
		return fmt.Errorf("egress: path %q: %s path cannot claim observed=true", p.ID, p.Classification)
	}
	claims := []struct {
		name string
		on   bool
	}{
		{"destination_policy", p.Controls.DestinationPolicy},
		{"detection", p.Controls.Detection},
		{"prompt_injection", p.Controls.PromptInjection},
		{"secret_dlp", p.Controls.SecretDLP},
		{"decision_enforcement", p.Controls.DecisionEnforcement},
		{"evidence", p.Controls.Evidence},
		{"session_isolation", p.Controls.SessionIsolation},
		{"lifecycle", p.Controls.Lifecycle},
		{"redirect_safety", p.Controls.RedirectSafety},
		{"tls_verification", p.Controls.TLSVerification},
		{"stream_boundary_inspection", p.Controls.StreamBoundaryInspection},
	}
	for _, claim := range claims {
		if claim.on {
			return fmt.Errorf("egress: path %q: %s path cannot claim %s enforcement", p.ID, p.Classification, claim.name)
		}
	}
	return nil
}

func formatControls(in []Control) string {
	if len(in) == 0 {
		return "[]"
	}
	parts := make([]string, len(in))
	for i, c := range in {
		parts[i] = string(c)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// CanonicalJSON renders the registry deterministically for auditing.
func (r *Registry) CanonicalJSON() ([]byte, error) {
	return json.MarshalIndent(struct {
		Paths []Path `json:"paths"`
	}{Paths: r.Entries()}, "", "  ")
}

// Builtin returns a fresh registry containing every network path discovered in
// the Phase 8.1 audit and Phase 8.2 inspection. It is intentionally honest:
// known partial, unprotected, and unsupported paths are recorded explicitly.
func Builtin() *Registry {
	r := New()
	for _, p := range builtinPaths() {
		if err := r.Register(p); err != nil {
			panic("egress: invalid builtin registry: " + err.Error())
		}
	}
	return r
}

func builtinPaths() []Path {
	na := func(p Path) Path {
		p.NotApplicable = nonApplicableControls(p)
		return p
	}

	return []Path{
		na(Path{
			ID:             "proxy.fetch.http",
			Name:           "Fetch proxy HTTP/HTTPS GET/POST egress",
			Transport:      "http",
			Protocol:       "HTTP/1.1, HTTP/2 over TLS",
			Direction:      "inbound-outbound",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/proxy.Proxy.handleFetch",
				"internal/proxy.Proxy.InspectHTTPResponse",
				"internal/scanner.Scanner.Scan",
				"internal/decision.EnforcementAdapter",
				"internal/network.PinnedDialer",
			},
			CodePaths: []string{
				"internal/proxy/proxy.go",
				"internal/proxy/dialer.go",
				"internal/proxy/pipeline.go",
				"internal/network/dial.go",
				"internal/network/resolve.go",
			},
			Group:        "http_egress",
			Capabilities: Capabilities{TLS: true, Redirects: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, RedirectSafety: true, TLSVerification: true,
			},
			Notes: "Full URL/SSRF/DNS pinning, request/response inspection, prompt-injection, DLP, media policy, browser shield, and per-hop redirect validation are applied. Every redirect hop is scanned, authorized, and evidenced before the next hop; the final response inspection and evidence are attributed to the actual final URL. HTTPS-to-HTTP redirect downgrades are blocked, and idle connections are closed after each fetch.",
		}),
		na(Path{
			ID:             "proxy.forward.http",
			Name:           "Forward HTTP proxy request egress",
			Transport:      "http",
			Protocol:       "HTTP/1.1, HTTP/2 over TLS",
			Direction:      "inbound-outbound",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/proxy.Proxy.handleForwardHTTP",
				"internal/proxy.Proxy.forwardHTTPRequest",
				"internal/proxy.Proxy.InspectHTTPRequest",
				"internal/proxy.Proxy.InspectHTTPResponse",
				"internal/scanner.Scanner.Scan",
			},
			CodePaths: []string{
				"internal/proxy/forward.go",
				"internal/proxy/egress_proxy.go",
				"internal/proxy/dialer.go",
				"internal/proxy/pipeline.go",
				"internal/proxy/proxy.go",
			},
			Group:        "http_egress",
			Capabilities: Capabilities{TLS: true, Redirects: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, RedirectSafety: true, TLSVerification: true,
			},
			Notes: "Full request/response inspection and evidence are applied. Redirects are returned without following, but the Location target is resolved, scheme/userinfo/downgrade checked, scanned through destination policy, adapter-enforced, and evidenced before the response is released. The next hop still depends on the client re-entering Watchman's proxy; idle connections are closed after each request.",
		}),
		na(Path{
			ID:             "proxy.connect.opaque",
			Name:           "Forward CONNECT opaque TCP/TLS tunnel",
			Transport:      "tcp",
			Protocol:       "TLS passthrough (RFC 6455 style tunnel), SNI checked",
			Direction:      "inbound-outbound",
			Scope:          ScopeAgentNetwork,
			Classification: PartiallyEnforced,
			Components: []string{
				"internal/proxy.Proxy.handleConnect",
				"internal/proxy.SafeDialContext",
				"internal/proxy.inspectConnectSNI",
				"internal/network.PinnedDialer",
			},
			CodePaths: []string{
				"internal/proxy/forward.go",
				"internal/proxy/egress_proxy.go",
				"internal/proxy/sni.go",
				"internal/proxy/proxy.go",
				"internal/network/dial.go",
			},
			Capabilities: Capabilities{TLS: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: false,
				SecretDLP: false, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
			},
			Notes: "CONNECT destination, port, SNI, DNS pinning, SSRF, tunnel limits, and session close registry are enforced. Encrypted tunnel payload is not decrypted, so prompt-injection detection and secret DLP cannot inspect it. Enable TLS interception (proxy.connect.mitm) for content inspection; TLS is end-to-end and certificate verification remains on the client.",
		}),
		na(Path{
			ID:             "proxy.connect.mitm",
			Name:           "Forward CONNECT with TLS interception",
			Transport:      "https",
			Protocol:       "HTTP/1.1, HTTP/2, TLS 1.2+",
			Direction:      "inbound-outbound",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/proxy.Proxy.interceptTLSTunnel",
				"internal/proxy.Proxy.forwardHTTPRequest",
				"internal/proxy.Proxy.InspectHTTPRequest",
				"internal/proxy.Proxy.InspectHTTPResponse",
				"internal/proxy.Proxy.handleWebSocket",
				"internal/scanner.Scanner.Scan",
			},
			CodePaths: []string{
				"internal/proxy/forward.go",
				"internal/proxy/websocket.go",
				"internal/proxy/pipeline.go",
				"internal/proxy/proxy.go",
			},
			Group:        "http_egress",
			Capabilities: Capabilities{TLS: true, Redirects: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, RedirectSafety: true, TLSVerification: true,
			},
			Notes: "Decrypted inner HTTP requests run the full URL, request, response, SSE/WebSocket, evidence, and session pipeline; upstream TLS is verified without weakening. Inner redirects are returned unfollowed, and their Location targets are validated, scanned, enforced, and evidenced before release.",
		}),
		na(Path{
			ID:             "proxy.sse.stream",
			Name:           "HTTP SSE streaming response (forward/MITM)",
			Transport:      "sse",
			Protocol:       "HTTP/1.1, HTTP/2, text/event-stream",
			Direction:      "inbound-outbound",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/proxy.Proxy.streamHTTPResponseSSE",
				"internal/httpstream.RollingWindow",
				"internal/scanner.Scanner.ScanResponseWithSuppress",
				"internal/scanner.Scanner.ScanTextForDLP",
				"internal/proxy.Proxy.emitDecision",
			},
			CodePaths: []string{
				"internal/proxy/sse_stream.go",
				"internal/proxy/forward.go",
			},
			Group:        "sse",
			Capabilities: Capabilities{TLS: true, Stream: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
				StreamBoundaryInspection: true,
			},
			Notes: "Event-by-event rolling inspection across boundaries, partial-forwarded metadata, idle/max-event/total-byte caps, evidence, and stream close handling. Fetch SSE is not streamed separately; it uses the buffered fetch response path with byte/time caps.",
		}),
		na(Path{
			ID:             "proxy.websocket",
			Name:           "WebSocket proxy (bidirectional frames)",
			Transport:      "websocket",
			Protocol:       "RFC 6455 over HTTP/1.1 (ws/wss)",
			Direction:      "bidirectional",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/proxy.Proxy.handleWebSocket",
				"internal/httpstream.RollingWindow",
				"internal/scanner.Scanner.ScanWebSocket",
				"internal/wsutil.FragmentState",
				"internal/proxy.Proxy.emitDecision",
			},
			CodePaths: []string{
				"internal/proxy/websocket.go",
				"internal/proxy/dialer.go",
				"internal/wsutil/wsutil.go",
			},
			Group:        "websocket",
			Capabilities: Capabilities{TLS: true, Stream: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
				StreamBoundaryInspection: true,
			},
			Notes: "Handshake URL/SSRF/request-policy enforcement, compression-extension stripping, bidirectional text-frame rolling inspection, binary-frame rejection, evidence, session tracking, and close cleanup. WebSocket over HTTP/2 extended CONNECT is not supported.",
		}),
		na(Path{
			ID:             "proxy.http2.https_upstream",
			Name:           "HTTP/2 over TLS upstream transport",
			Transport:      "https",
			Protocol:       "HTTP/2 (ALPN over TLS 1.2+)",
			Direction:      "outbound",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/proxy.Proxy.handleFetch",
				"internal/proxy.Proxy.forwardHTTPRequest",
				"internal/proxy.Proxy.handleWebSocket",
				"internal/mcp.HTTPHandler",
				"internal/evidence/remote.Endpoint",
			},
			CodePaths: []string{
				"internal/proxy/proxy.go",
				"internal/proxy/forward.go",
				"internal/mcp/proxy_http.go",
				"internal/mcp/transport/httpclient.go",
				"internal/evidence/remote/guard.go",
			},
			Capabilities: Capabilities{TLS: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
			},
			Notes: "Go's HTTP transport negotiates HTTP/2 via ALPN through cloned default transports with TLS verification retained; request/response/SSE inspection is transport-independent. h2c (cleartext HTTP/2) is not supported, and WebSocket RFC 8441 extended CONNECT is not implemented.",
		}),
		na(Path{
			ID:                "http2.cleartext",
			Name:              "Cleartext HTTP/2 (h2c)",
			Transport:         "http",
			Protocol:          "HTTP/2 prior knowledge / h2c upgrade",
			Direction:         "outbound",
			Scope:             ScopeAgentNetwork,
			Classification:    Unsupported,
			Components:        nil,
			Capabilities:      Capabilities{},
			Controls:          Controls{},
			UnsupportedReason: "Watchman has no h2c listener or upstream h2c transport; plaintext forward traffic is handled only as HTTP/1.1.",
			Notes:             "Explicitly unsupported. Clients attempting h2c outside the HTTP/1.1 proxy boundary are covered by process.raw_tcp.direct; no secure coverage is claimed.",
		}),
		na(Path{
			ID:                "http3.quic",
			Name:              "HTTP/3 / QUIC upstream transport",
			Transport:         "quic",
			Protocol:          "HTTP/3 over QUIC (TLS 1.3)",
			Direction:         "outbound",
			Scope:             ScopeAgentNetwork,
			Classification:    Unsupported,
			Components:        nil,
			Capabilities:      Capabilities{TLS: true},
			Controls:          Controls{},
			UnsupportedReason: "Watchman uses Go net/http HTTP/1.1 and HTTP/2 only; there is no HTTP/3/QUIC listener, proxy relay, or upstream transport.",
			Notes:             "Explicitly unsupported. Direct QUIC from a local process or MCP subprocess is unmediated UDP egress (process.raw_udp.direct); host/network egress policy must block it.",
		}),
		na(Path{
			ID:             "mcp.http.listener.json",
			Name:           "MCP Streamable HTTP listener JSON request/response",
			Transport:      "http",
			Protocol:       "HTTP/1.1, HTTP/2, JSON-RPC 2.0",
			Direction:      "inbound-outbound",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/mcp.HTTPHandler.ServeHTTP",
				"internal/mcp.HTTPHandler.handlePost",
				"internal/mcp.Inspector.InspectRequest",
				"internal/mcp.Inspector.InspectResponse",
				"internal/proxy.SafeDialContext",
				"internal/network.PinnedDialer",
			},
			CodePaths: []string{
				"internal/mcp/proxy_http.go",
				"internal/mcp/inspect.go",
				"internal/cli/runtime/run.go",
			},
			Group:        "mcp_http",
			Capabilities: Capabilities{TLS: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
			},
			Notes: "Inbound origin/token/session binding, header DLP, body encoding/limits, request/response inspection, MCP tool policy and session chains, evidence failure blocking, pinned upstream dialing, redirects disabled, and response body cleanup. Upstream URL is fixed and validated at startup.",
		}),
		na(Path{
			ID:             "mcp.http.listener.sse",
			Name:           "MCP Streamable HTTP listener SSE streams (POST response and GET stream)",
			Transport:      "sse",
			Protocol:       "HTTP/1.1, HTTP/2, text/event-stream, JSON-RPC 2.0",
			Direction:      "inbound-outbound",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/mcp.HTTPHandler.relaySSEResponse",
				"internal/mcp.HTTPHandler.handleGetSSE",
				"internal/httpstream.RollingWindow",
				"internal/mcp.Inspector.InspectResponse",
				"internal/mcp.HTTPHandler.emitDecision",
			},
			CodePaths: []string{
				"internal/mcp/proxy_http.go",
				"internal/mcp/inspect.go",
			},
			Group:        "sse",
			Capabilities: Capabilities{TLS: true, Stream: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
				StreamBoundaryInspection: true,
			},
			Notes: "Rolling cross-event prompt-injection and inbound DLP scanning, per-event JSON-RPC inspection, event/byte caps, evidence, session tracking, ConnRegistry registration, and stream body close cleanup.",
		}),
		na(Path{
			ID:             "mcp.http.bridge.json",
			Name:           "MCP stdio-to-HTTP upstream bridge JSON exchanges",
			Transport:      "http",
			Protocol:       "HTTP/1.1, HTTP/2, JSON-RPC 2.0",
			Direction:      "bidirectional",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/mcp.RunHTTPBridge",
				"internal/mcp.transport.HTTPClient",
				"internal/mcp.Inspector.InspectRequest",
				"internal/mcp.Inspector.InspectResponse",
				"internal/proxy.SafeDialContext",
			},
			CodePaths: []string{
				"internal/mcp/proxy_http.go",
				"internal/mcp/transport/httpclient.go",
				"internal/mcp/inspect.go",
				"internal/proxy/dialer.go",
			},
			Group:        "mcp_http",
			Capabilities: Capabilities{TLS: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
			},
			Notes: "Stdio JSON-RPC requests and responses are inspected, pinned, evidenced, session-scoped, redirect-disabled, and bounded. The upstream HTTP client uses a pinned default dialer when no explicit dialer is supplied.",
		}),
		na(Path{
			ID:             "mcp.http.bridge.sse",
			Name:           "MCP stdio-to-HTTP bridge SSE upstream stream",
			Transport:      "sse",
			Protocol:       "HTTP/1.1, HTTP/2, text/event-stream, JSON-RPC 2.0",
			Direction:      "bidirectional",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/mcp.RunHTTPBridge",
				"internal/mcp.transport.HTTPClient.SendMessage",
				"internal/mcp.transport.SSEReader",
				"internal/mcp.Inspector.InspectResponse",
				"internal/httpstream.RollingWindow",
			},
			CodePaths: []string{
				"internal/mcp/proxy_http.go",
				"internal/mcp/transport/httpclient.go",
				"internal/mcp/transport/sse.go",
			},
			Group:        "sse",
			Capabilities: Capabilities{TLS: true, Stream: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
				StreamBoundaryInspection: true,
			},
			Notes: "Each SSE event is inspected as an independent message, and a rolling overlap window scans adjacent events for split prompt-injection and inbound secret payloads before forwarding. A cross-event block prevents the tail event from reaching the client, records evidence, and applies the same fail-closed policy as proxy.sse.stream and mcp.http.listener.sse.",
		}),
		na(Path{
			ID:             "mcp.ws.bridge",
			Name:           "MCP stdio-to-WebSocket bridge",
			Transport:      "websocket",
			Protocol:       "RFC 6455 over ws/wss, JSON-RPC 2.0",
			Direction:      "bidirectional",
			Scope:          ScopeAgentNetwork,
			Classification: FullyEnforced,
			Components: []string{
				"internal/mcp.RunWSProxy",
				"internal/mcp.RunPipeline",
				"internal/mcp.transport.DialWS",
				"internal/mcp.transport.WSClient",
				"internal/mcp.Inspector.InspectRequest",
				"internal/mcp.Inspector.InspectResponse",
				"internal/proxy.SafeDialContext",
			},
			CodePaths: []string{
				"internal/mcp/proxy_ws.go",
				"internal/mcp/proxy_stdio.go",
				"internal/mcp/transport/wsclient.go",
				"internal/mcp/inspect.go",
			},
			Group:        "websocket",
			Capabilities: Capabilities{TLS: true, Stream: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
				SecretDLP: true, DecisionEnforcement: true, Evidence: true,
				SessionIsolation: true, Lifecycle: true, TLSVerification: true,
				StreamBoundaryInspection: true,
			},
			Notes: "Fragmented text frames are reassembled with size bounds before JSON-RPC inspection; binary frames are rejected. Bidirectional inspection, evidence, session/chain cleanup, pinned dialing, and connection close are applied.",
		}),
		na(Path{
			ID:             "mcp.stdio.pipe",
			Name:           "MCP stdio pipe mediation (local process IPC)",
			Transport:      "stdio",
			Protocol:       "newline-delimited JSON-RPC 2.0",
			Direction:      "local",
			Scope:          ScopeAgentLocal,
			Classification: FullyEnforced,
			Components: []string{
				"internal/mcp.RunStdioProxy",
				"internal/mcp.RunPipeline",
				"internal/mcp.Inspector.InspectRequest",
				"internal/mcp.Inspector.InspectResponse",
				"internal/mcp.transport.StdioReader",
			},
			CodePaths: []string{
				"internal/mcp/proxy_stdio.go",
				"internal/mcp/proxy_ws.go",
				"internal/mcp/inspect.go",
			},
			Capabilities: Capabilities{},
			Controls: Controls{
				Observed: true, Detection: true, PromptInjection: true, SecretDLP: true,
				DecisionEnforcement: true, Evidence: true, SessionIsolation: true, Lifecycle: true,
			},
			Notes: "Not a network egress path, but MCP client/server communication can be carried over stdio. Bidirectional JSON-RPC inspection, tool policy, evidence, session isolation, timeout handling, and close cleanup are applied on the pipe.",
		}),
		na(Path{
			ID:             "dns.resolution",
			Name:           "Watchman-mediated DNS resolution and pinning",
			Transport:      "dns",
			Protocol:       "System resolver (UDP/TCP DNS), static host overrides",
			Direction:      "outbound",
			Scope:          ScopeAgentNetwork,
			Classification: PartiallyEnforced,
			Components: []string{
				"internal/scanner.Scanner.Scan",
				"internal/scanner.Scanner.LookupHost",
				"internal/network.SecureResolver",
				"internal/network.AddressPolicy",
				"internal/network.PinnedDialer",
			},
			CodePaths: []string{
				"internal/network/resolve.go",
				"internal/network/classify.go",
				"internal/network/dial.go",
				"internal/scanner/dnsresolver.go",
				"internal/scanner/core.go",
				"internal/scanner/url.go",
			},
			Capabilities: Capabilities{},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: false,
				SecretDLP: true, DecisionEnforcement: true, Evidence: false,
				SessionIsolation: true, Lifecycle: true,
			},
			Notes: "URL/hostname scanning (including core URL DLP and domain policy) runs before resolution; resolver timeouts, answer bounds, fail-closed malformed/mixed-answer checks, all-answer validation, and pinned dialing apply. DNS query/answer transport itself is the OS resolver, which Watchman does not encrypt or inspect, and individual resolution lookups are not separate evidence events. Prompt-injection scanning is not applied to DNS metadata.",
		}),
		na(Path{
			ID:                "dns.encrypted_transport",
			Name:              "Encrypted DNS transport (DoH/DoT)",
			Transport:         "dns",
			Protocol:          "DNS over HTTPS / DNS over TLS",
			Direction:         "outbound",
			Scope:             ScopeAgentNetwork,
			Classification:    Unsupported,
			Components:        nil,
			Capabilities:      Capabilities{TLS: true},
			Controls:          Controls{},
			UnsupportedReason: "Watchman has no built-in DoH/DoT client; resolver calls delegate to the configured system resolver or injected test resolver.",
			Notes:             "Explicitly unsupported as a separate path. The operating system resolver may use DoH/DoT transparently, which Watchman does not observe or control.",
		}),
		na(Path{
			ID:             "process.raw_tcp.direct",
			Name:           "Unmediated direct TCP egress (MCP subprocess/local process)",
			Transport:      "tcp",
			Protocol:       "Arbitrary TCP, including TLS",
			Direction:      "outbound",
			Scope:          ScopeProcess,
			Classification: Unprotected,
			Components:     nil,
			Capabilities:   Capabilities{TLS: true},
			Controls:       Controls{},
			Notes:          "A supervised MCP subprocess or any local process with OS network privileges can open sockets directly and bypass Watchman proxy mediation. Application sandboxing does not provide host network egress isolation; deploy host/container egress policy or network namespaces for this control.",
		}),
		na(Path{
			ID:             "process.raw_udp.direct",
			Name:           "Unmediated direct UDP/QUIC egress (MCP subprocess/local process)",
			Transport:      "udp",
			Protocol:       "Arbitrary UDP, including QUIC/HTTP-3 and direct DNS",
			Direction:      "outbound",
			Scope:          ScopeProcess,
			Classification: Unprotected,
			Components:     nil,
			Capabilities:   Capabilities{},
			Controls:       Controls{},
			Notes:          "A supervised MCP subprocess or local process can send UDP directly, including QUIC and DNS queries, without Watchman observation or policy enforcement. Host/container egress controls are required.",
		}),
		na(Path{
			ID:             "process.unix_socket.direct",
			Name:           "Unmediated Unix domain socket communication (MCP subprocess/local process)",
			Transport:      "unix",
			Protocol:       "Unix domain stream/datagram sockets",
			Direction:      "local",
			Scope:          ScopeProcess,
			Classification: Unprotected,
			Components:     nil,
			Capabilities:   Capabilities{},
			Controls:       Controls{},
			Notes:          "Watchman implements no Unix domain socket mediation or proxy listener. Local processes can use filesystem sockets to reach local daemons or proxies outside Watchman's observation; OS filesystem permissions and sandbox policy are the only controls.",
		}),
		na(Path{
			ID:             "cli.admin_client.http",
			Name:           "CLI admin API client egress",
			Transport:      "http",
			Protocol:       "HTTP/HTTPS JSON admin API",
			Direction:      "outbound",
			Scope:          ScopeControlPlane,
			Classification: PartiallyEnforced,
			Components: []string{
				"internal/cli/runtime.resolveAdminClient",
				"internal/cli/runtime.adminClient.doJSON",
				"internal/network.PinnedDialer",
			},
			CodePaths: []string{
				"internal/cli/runtime/admin_client.go",
			},
			Capabilities: Capabilities{TLS: true, Redirects: true},
			Controls: Controls{
				Observed: false, DestinationPolicy: true, Lifecycle: true,
				RedirectSafety: true, TLSVerification: true,
			},
			Notes: "Operator-invoked CLI requests to the configured Watchman admin API use a pinned validating dialer that permits explicitly private operator destinations while blocking metadata, link-local, multicast, unspecified, and zone-scoped addresses, disables environment proxies and redirects, requires TLS 1.2+, caps responses at 1 MiB, closes bodies, and applies a 10-second timeout. Calls are not recorded as decision evidence, so observation remains a gap.",
		}),
		na(Path{
			ID:             "evidence.remote.delivery.https",
			Name:           "Background remote evidence delivery",
			Transport:      "https",
			Protocol:       "HTTPS (HTTP/2 preferred), optional AWS SigV4",
			Direction:      "outbound",
			Scope:          ScopeControlPlane,
			Classification: FullyEnforced,
			Components: []string{
				"internal/evidence/remote.Forwarder",
				"internal/evidence/remote.HTTPSink",
				"internal/evidence/remote.Endpoint",
				"internal/network.SecureResolver",
			},
			CodePaths: []string{
				"internal/evidence/remote/forwarder.go",
				"internal/evidence/remote/httpsink.go",
				"internal/evidence/remote/guard.go",
				"internal/evidence/remote/fromconfig.go",
				"internal/evidence/remote/sigv4.go",
				"internal/evidence/remote/queue.go",
				"internal/enforce/engine.go",
			},
			Capabilities: Capabilities{TLS: true, Redirects: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Lifecycle: true,
				RedirectSafety: true, TLSVerification: true,
			},
			Notes: "Watchman-generated evidence (not raw agent content) is delivered by a bounded persistent queue with retries, backoff, idempotency, drain/close cleanup, SSRF-guarded SecureResolver endpoint validation, TLS verification without skip, and same-origin redirect validation. Agent prompt-injection/DLP controls are not applicable to this control-plane path.",
		}),
		na(Path{
			ID:             "evidence.remote.fetch.https",
			Name:           "Remote evidence verification fetch",
			Transport:      "https",
			Protocol:       "HTTPS (HTTP/2 preferred)",
			Direction:      "outbound",
			Scope:          ScopeControlPlane,
			Classification: FullyEnforced,
			Components: []string{
				"internal/evidence/remote.FetchRecords",
				"internal/evidence/remote.Endpoint",
				"internal/network.SecureResolver",
			},
			CodePaths: []string{
				"internal/evidence/remote/fetch.go",
				"internal/evidence/remote/guard.go",
			},
			Capabilities: Capabilities{TLS: true, Redirects: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Lifecycle: true,
				RedirectSafety: true, TLSVerification: true,
			},
			Notes: "Read-only bounded GET using the same SSRF-guarded, TLS-verified Endpoint and redirect restrictions; response body is read with a hard cap and closed. Agent content inspection is not applicable to this control-plane verification fetch.",
		}),
		na(Path{
			ID:             "telemetry.http.export",
			Name:           "Telemetry HTTP export (webhook/Splunk/Elastic)",
			Transport:      "https",
			Protocol:       "HTTPS (HTTP/2 preferred), JSON/NDJSON",
			Direction:      "outbound",
			Scope:          ScopeControlPlane,
			Classification: FullyEnforced,
			Components: []string{
				"internal/telemetry.Runner",
				"internal/telemetry.httpExporter",
				"internal/evidence/remote.Endpoint",
				"internal/network.SecureResolver",
			},
			CodePaths: []string{
				"internal/telemetry/exporters.go",
				"internal/telemetry/runner.go",
				"internal/evidence/remote/guard.go",
				"internal/telemetry/fromconfig.go",
				"internal/enforce/engine.go",
			},
			Capabilities: Capabilities{TLS: true, Redirects: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Lifecycle: true,
				RedirectSafety: true, TLSVerification: true,
			},
			Notes: "Bounded async runner with retries/dedupe/drop accounting, response-size caps, connection close on exporter Close, guarded Endpoint SSRF validation, TLS verification without skip, and same-origin redirect validation. Plain HTTP requires explicit operator allow_insecure_http opt-in. Telemetry payloads are Watchman-generated; agent inspection controls are not applicable.",
		}),
		na(Path{
			ID:             "telemetry.syslog.udp",
			Name:           "Syslog UDP export",
			Transport:      "udp",
			Protocol:       "RFC 5424 syslog over UDP",
			Direction:      "outbound",
			Scope:          ScopeControlPlane,
			Classification: FullyEnforced,
			Components: []string{
				"internal/telemetry.Runner",
				"internal/telemetry.syslogExporter",
				"internal/network.PinnedDialer",
			},
			CodePaths: []string{
				"internal/telemetry/exporters.go",
				"internal/telemetry/runner.go",
			},
			Capabilities: Capabilities{},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Lifecycle: true,
			},
			Notes: "Operator-configured control-plane destination. Pinned dialer validates every resolved address, permits private networks explicitly, and still blocks metadata/link-local/multicast/unspecified/zone floor ranges; per-export timeout, deadline, and connection close apply. Plain UDP has no TLS; agent inspection controls are not applicable.",
		}),
		na(Path{
			ID:             "telemetry.syslog.tcp",
			Name:           "Syslog TCP export",
			Transport:      "tcp",
			Protocol:       "RFC 5424 syslog over TCP",
			Direction:      "outbound",
			Scope:          ScopeControlPlane,
			Classification: FullyEnforced,
			Components: []string{
				"internal/telemetry.Runner",
				"internal/telemetry.syslogExporter",
				"internal/network.PinnedDialer",
			},
			CodePaths: []string{
				"internal/telemetry/exporters.go",
				"internal/telemetry/runner.go",
			},
			Capabilities: Capabilities{},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Lifecycle: true,
			},
			Notes: "Pinned, floor-blocked control-plane TCP dialer with bounded timeout, write deadline, and connection close. Plain TCP has no TLS; agent inspection controls are not applicable.",
		}),
		na(Path{
			ID:             "telemetry.syslog.tls",
			Name:           "Syslog TLS export",
			Transport:      "tls",
			Protocol:       "RFC 5424 syslog over TLS 1.2+",
			Direction:      "outbound",
			Scope:          ScopeControlPlane,
			Classification: FullyEnforced,
			Components: []string{
				"internal/telemetry.Runner",
				"internal/telemetry.syslogExporter",
				"internal/network.PinnedDialer",
			},
			CodePaths: []string{
				"internal/telemetry/exporters.go",
				"internal/telemetry/runner.go",
			},
			Capabilities: Capabilities{TLS: true},
			Controls: Controls{
				Observed: true, DestinationPolicy: true, Lifecycle: true,
				TLSVerification: true,
			},
			Notes: "Pinned, floor-blocked dialer followed by TLS 1.2+ with ServerName and certificate verification against system or operator CA, bounded handshake/write deadlines, and connection close. Agent inspection controls are not applicable.",
		}),
	}
}
