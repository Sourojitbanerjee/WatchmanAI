// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package mcp implements Watchman's MCP & A2A security mediation boundary:
// protocol framing inspection, tool-call argument scanning, tool poisoning and
// rug-pull drift detection, deterministic tool policy, per-session binding,
// and bidirectional stdio / Streamable HTTP / WebSocket proxies.
package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/budget"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/contract"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/filescan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/chains"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/jsonrpc"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/policy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/tools"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

type inspectorPolicy struct {
	cfg        *config.Config
	toolPolicy *policy.Config
	chains     *chains.Matcher
	budget     *budget.Limiter
	contract   *contract.Contract
}

// Inspector mediates MCP and A2A requests and responses against Phase 2 scanners
// and Phase 3 protocol/policy controls without duplicating scanner logic.
type Inspector struct {
	policy                atomic.Pointer[inspectorPolicy]
	updateMu              sync.Mutex
	adapterMu             sync.RWMutex
	Config                *config.Config
	Scanner               *scanner.Scanner
	ToolPolicy            *policy.Config
	Chains                *chains.Matcher
	ToolBaseline          *tools.ToolBaseline
	CardBaseline          *CardBaseline
	ExtraPoison           []rules.CompiledToolPoisonRule
	Adapter               decision.EnforcementAdapter
	Evidence              decision.EvidenceRecorder
	Audit                 *audit.Logger
	AgentID               string
	AllowUnboundResponses bool
	RequireInitialized    bool
	DeniedMethods         map[string]struct{}
	Target                string
	MaxMessageBytes       int
}

// NewInspector builds a configured MCP Inspector with safe defaults.
func NewInspector(cfg *config.Config, sc *scanner.Scanner, auditLog *audit.Logger, extraPoison []rules.CompiledToolPoisonRule) (*Inspector, error) {
	if cfg == nil {
		cfg = config.Defaults()
	}
	cfg = cfg.Clone()
	var polCfg *policy.Config
	if cfg.MCPToolPolicy.Enabled {
		var err error
		polCfg, err = policy.New(cfg.MCPToolPolicy)
		if err != nil {
			return nil, err
		}
	}
	var enforcePtr *bool
	if cfg.Enforce != nil {
		enforcePtr = cfg.Enforce
	}
	chainMatcher := chains.New(cfg.ToolChainDetection)
	lim := budget.New(cfg.Budget)
	var ctr *contract.Contract
	if cfg.Contract.Enabled {
		var err error
		ctr, err = contract.Load(cfg.Contract.Path, cfg.Contract.PublicKeyPath)
		if err != nil {
			return nil, err
		}
	}
	ins := &Inspector{
		Config:          cfg,
		Scanner:         sc,
		ToolPolicy:      polCfg,
		Chains:          chainMatcher,
		ToolBaseline:    tools.NewToolBaseline(),
		CardBaseline:    NewCardBaseline(),
		ExtraPoison:     extraPoison,
		Adapter:         decision.BoundaryAdapter{Enforce: enforcePtr},
		Audit:           auditLog,
		MaxMessageBytes: 10 * 1024 * 1024,
	}
	ins.policy.Store(&inspectorPolicy{cfg: cfg, toolPolicy: polCfg, chains: chainMatcher, budget: lim, contract: ctr})
	return ins, nil
}

// UpdateConfig validates and atomically swaps the inspector's policy snapshot.
// Old in-flight decisions keep the previous snapshot; new decisions cannot be
// affected by caller mutation of the candidate config.
func (ins *Inspector) UpdateConfig(cfg *config.Config) error {
	if ins == nil {
		return fmt.Errorf("mcp: nil inspector")
	}
	if cfg == nil {
		return fmt.Errorf("mcp: nil config")
	}
	// Serialize reloads so the exported compatibility fields stay consistent and
	// concurrent updates cannot interleave adapter and snapshot swaps.
	ins.updateMu.Lock()
	defer ins.updateMu.Unlock()
	candidate := cfg.Clone()
	if candidate == nil {
		return fmt.Errorf("mcp: nil config")
	}
	if err := candidate.Validate(); err != nil {
		return err
	}
	var polCfg *policy.Config
	if candidate.MCPToolPolicy.Enabled {
		var err error
		polCfg, err = policy.New(candidate.MCPToolPolicy)
		if err != nil {
			return err
		}
	}
	ins.adapterMu.RLock()
	adapter := ins.Adapter
	ins.adapterMu.RUnlock()
	if updater, ok := adapter.(interface{ UpdateConfigChecked(*config.Config) error }); ok {
		if err := updater.UpdateConfigChecked(candidate); err != nil {
			return err
		}
	}
	chainMatcher := chains.New(candidate.ToolChainDetection)
	lim := budget.New(candidate.Budget)
	var ctr *contract.Contract
	if candidate.Contract.Enabled {
		var err error
		ctr, err = contract.Load(candidate.Contract.Path, candidate.Contract.PublicKeyPath)
		if err != nil {
			return err
		}
	}
	ins.policy.Store(&inspectorPolicy{cfg: candidate, toolPolicy: polCfg, chains: chainMatcher, budget: lim, contract: ctr})
	ins.Config = candidate
	ins.ToolPolicy = polCfg
	ins.Chains = chainMatcher
	if _, isBoundary := adapter.(decision.BoundaryAdapter); isBoundary {
		ins.adapterMu.Lock()
		ins.Adapter = decision.BoundaryAdapter{Enforce: candidate.Enforce}
		ins.adapterMu.Unlock()
	}
	return nil
}

// EnsureTarget sets the inspector target once when it is still empty. It is
// safe to call from a transport constructor before requests are served.
func (ins *Inspector) EnsureTarget(target string) {
	if ins == nil {
		return
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return
	}
	ins.updateMu.Lock()
	defer ins.updateMu.Unlock()
	if ins.Target == "" {
		ins.Target = target
	}
}

// targetHost returns the hostname portion of Target for host-scoped scanner
// exemptions and suppressions. Target may be a full upstream URL.
func (ins *Inspector) targetHost() string {
	if ins == nil {
		return ""
	}
	t := strings.TrimSpace(ins.Target)
	if t == "" {
		return ""
	}
	if u, err := url.Parse(t); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return t
}

// EnablePersistentBaseline switches tool drift tracking to a persistent file
// baseline under mcp_tool_policy.quarantine_dir keyed by server target.
func (ins *Inspector) EnablePersistentBaseline(target string) error {
	cfg := ins.effectiveConfig()
	if ins == nil || cfg == nil || !cfg.MCPToolScanning.PersistBaseline {
		return nil
	}
	dir := cfg.MCPToolPolicy.QuarantineDir
	if dir == "" {
		dir = config.Defaults().MCPToolPolicy.QuarantineDir
	}
	if strings.TrimSpace(target) == "" {
		target = "default"
	}
	var hmacKey []byte
	if kf := strings.TrimSpace(cfg.MCPToolScanning.BaselineHMACKeyFile); kf != "" {
		rawKey, err := securefile.Read(kf, securefile.Options{
			MaxBytes:        4096,
			DisallowedPerms: securefile.DisallowGroupOrWorldAccess,
			RejectSymlink:   true,
		})
		if err != nil {
			return fmt.Errorf("read mcp_tool_scanning.baseline_hmac_key_file %q: %w", kf, err)
		}
		hmacKey = bytes.TrimSpace(rawKey)
	}
	b, err := tools.NewPersistentToolBaselineWithKey(tools.BaselinePath(dir, target), hmacKey)
	if err != nil {
		return err
	}
	ins.ToolBaseline = b
	ins.EnsureTarget(target)
	return nil
}

// InspectRequest parses, validates, normalizes, and scans an outbound agent -> server
// MCP or A2A message (object or JSON-RPC batch). It returns the unified Decision,
// optional rewritten bytes (when redaction modifies arguments), and per-message RequestMeta
// so callers can track request IDs and handle replies safely.
func (ins *Inspector) InspectRequest(ctx context.Context, sess *session.State, raw []byte, transport string) (decision.Decision, []byte, []RequestMeta) {
	cfg := ins.effectiveConfig()
	if ins.MaxMessageBytes > 0 && len(raw) > ins.MaxMessageBytes {
		reqCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{})
		d := ins.applyAdapter(reqCtx, decision.Block(transport, "mcp_framing", blockreason.RequestBodyInspectionLimit, fmt.Sprintf("MCP request exceeds %d bytes", ins.MaxMessageBytes)))
		d = ins.finalizeDecision(reqCtx, "mcp_request", "", ins.Target, "", d, false)
		return d, nil, nil
	}

	if err := jsonrpc.ValidateMessage(raw, jsonrpc.DefaultMaxDepth); err != nil {
		code := blockreason.MCPParseError
		summary := "invalid MCP JSON-RPC request: " + redact.SanitizeLogString(err.Error())
		var d decision.Decision
		if cfg.MCPInputScanning.OnParseError == config.ActionWarn {
			d = decision.Warn(transport, "mcp_parser", code, summary)
		} else {
			d = decision.Block(transport, "mcp_parser", code, summary)
		}
		reqCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{})
		d = ins.finalizeDecision(reqCtx, "mcp_request", "", ins.Target, "", ins.applyAdapter(reqCtx, d), false)
		return d, nil, nil
	}

	msgs, isBatch, err := jsonrpc.ParseMessages(raw)
	if err != nil {
		reqCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{})
		d := ins.finalizeDecision(reqCtx, "mcp_request", "", ins.Target, "", ins.applyAdapter(reqCtx, decision.Block(transport, "mcp_parser", blockreason.MCPParseError, "malformed JSON-RPC request")), false)
		return d, nil, nil
	}

	metas := make([]RequestMeta, 0, len(msgs))
	var stageDecisions []decision.Decision
	outMsgs := make([]json.RawMessage, 0, len(msgs))
	modifiedAny := false
	var lastItemCtx context.Context

	for _, env := range msgs {
		if !env.IsRequest() {
			// Client replies (e.g. sampling responses) or malformed envelopes still get field scanned.
			d := ins.scanGenericJSONFields(ctx, env.Result, "mcp_client_reply", transport, false)
			if len(env.Params) > 0 {
				d = decision.Combine(d, ins.scanGenericJSONFields(ctx, env.Params, "mcp_client_reply", transport, false))
			}
			stageDecisions = append(stageDecisions, d)
			rawObj, _ := json.Marshal(env)
			outMsgs = append(outMsgs, rawObj)
			continue
		}

		dOne, modEnv, meta := ins.inspectSingleRequest(ctx, sess, env, transport)
		if sess != nil {
			meta.SessionID = sess.ID()
		}
		itemCtx, approvalID := ins.enrichActionContext(ctx, sess, env.Params, transport, meta)
		lastItemCtx = itemCtx
		if meta.ToolName != "" {
			dOne.SetMeta(decision.MetaTarget, meta.ToolName)
			dOne.SetMeta(decision.MetaAction, "tools/call:"+meta.ToolName)
		} else {
			dOne.SetMeta(decision.MetaAction, meta.Method)
		}
		if approvalID != "" {
			dOne.SetMeta(decision.MetaApprovalID, approvalID)
		}
		dOne = ins.applyAdapter(itemCtx, dOne)
		metas = append(metas, meta)
		stageDecisions = append(stageDecisions, dOne)
		if modEnv != nil {
			modifiedAny = true
			rawObj, _ := json.Marshal(modEnv)
			outMsgs = append(outMsgs, rawObj)
		} else {
			rawObj, _ := json.Marshal(env)
			outMsgs = append(outMsgs, rawObj)
		}
	}

	finalDecision := decision.Combine(stageDecisions...)
	if finalDecision.PolicyHash == "" {
		finalDecision.PolicyHash = cfg.CanonicalPolicyHash()
	}
	if sess != nil {
		finalDecision.SessionID = sess.ID()
	}

	toolLabel := ""
	methodLabel := ""
	if len(metas) > 0 {
		toolLabel = metas[0].ToolName
		methodLabel = metas[0].Method
	}
	finalCtx := ctx
	if isBatch {
		// Batch envelopes also pass top-level adapter verification (e.g. kill switch/containment
		// on client-reply batches or empty batches) without flattening already-denied items.
		batchCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{Method: methodLabel, ToolName: toolLabel})
		finalDecision = ins.applyAdapter(batchCtx, finalDecision)
		finalCtx = batchCtx
	} else if len(metas) == 0 {
		reqCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{})
		finalDecision = ins.applyAdapter(reqCtx, finalDecision)
		finalCtx = reqCtx
	} else if lastItemCtx != nil {
		finalCtx = lastItemCtx
	}
	finalDecision = ins.finalizeDecision(finalCtx, "mcp_request", methodLabel, ins.Target, toolLabel, finalDecision, false)

	if !finalDecision.Allowed {
		return finalDecision, nil, metas
	}
	if modifiedAny {
		var out []byte
		if isBatch {
			out, _ = json.Marshal(outMsgs)
		} else if len(outMsgs) == 1 {
			out = outMsgs[0]
		}
		return finalDecision, out, metas
	}
	return finalDecision, raw, metas
}

func (ins *Inspector) inspectSingleRequest(ctx context.Context, sess *session.State, env jsonrpc.Envelope, transport string) (decision.Decision, *jsonrpc.Envelope, RequestMeta) {
	cfg := ins.effectiveConfig()
	method := strings.TrimSpace(env.Method)
	kind := jsonrpc.ClassifyMethod(method)
	meta := RequestMeta{
		ID:     env.ID,
		Method: method,
		IsA2A:  kind == jsonrpc.MethodA2A,
	}

	// Explicit denied-method list if configured by caller/adapter.
	if len(ins.DeniedMethods) > 0 {
		if _, denied := ins.DeniedMethods[method]; denied {
			return decision.Block(transport, "mcp_method_policy", blockreason.MCPMethodDenied, fmt.Sprintf("MCP method %q is denied by policy", method)), nil, meta
		}
	}

	// Session initialization state machine enforcement.
	if kind == jsonrpc.MethodInitialize {
		protoVer := extractInitializeProtocolVersion(env.Params)
		if sess != nil {
			if err := sess.MarkInitializeStarted("", protoVer, time.Now()); err != nil {
				return decision.Block(transport, "mcp_session_binding", blockreason.MCPSessionBinding, err.Error()), nil, meta
			}
		}
		d := ins.scanGenericJSONFields(ctx, env.Params, "mcp_initialize", transport, false)
		return d, nil, meta
	}

	// Behavioral contract enforcement for MCP methods.
	if ctr := ins.activeContract(); ctr != nil {
		if cd := ctr.CheckMethod(method, transport, cfg.Contract.Action); !cd.Allowed {
			return cd, nil, meta
		}
	}

	if ins.RequireInitialized && kind != jsonrpc.MethodPing && kind != jsonrpc.MethodInitialized && sess != nil && !sess.Initialized() {
		return decision.Block(transport, "mcp_session_binding", blockreason.MCPSessionBinding, fmt.Sprintf("MCP method %q arrived before initialize completed", method)), nil, meta
	}

	if kind == jsonrpc.MethodA2A && cfg.A2AScanning.Enabled {
		dA2A := ScanA2APayload(ctx, env.Params, ins.Scanner, cfg.A2AScanning, "request", transport)
		return dA2A, nil, meta
	}

	if kind == jsonrpc.MethodToolsCall {
		return ins.inspectToolsCall(ctx, sess, env, transport, meta)
	}

	// All other MCP methods (tools/list, resources/read, resources/list, prompts/get,
	// sampling/createMessage, notifications/*, AND future unknown methods): scan all
	// arguments/params uniformly through Phase 2 scanners so future methods remain mediated.
	d := ins.scanGenericJSONFields(ctx, env.Params, "mcp_input", transport, false)
	if kind == jsonrpc.MethodUnknown && d.Verdict == decision.VerdictAllow {
		// Deterministic audit signal for unknown custom methods if input scanning is active.
		if cfg.MCPInputScanning.Enabled && ins.toolPolicy() != nil && ins.toolPolicy().DefaultAction == config.ActionBlock {
			f := finding.Finding{
				ID:       finding.DeterministicID("mcp_unknown_method", method),
				Scanner:  "mcp_input",
				RuleID:   "mcp_unknown_method_default_deny",
				Category: finding.CategoryContext,
				Severity: config.SeverityMedium,
				Action:   config.ActionBlock,
				Location: "mcp:method:" + method,
				Reason:   fmt.Sprintf("unknown MCP method %q blocked by strict default policy", method),
			}
			d = decision.Block(transport, "mcp_input", blockreason.MCPMethodDenied, f.Reason, f)
		}
	}
	return d, nil, meta
}

func (ins *Inspector) inspectToolsCall(ctx context.Context, sess *session.State, env jsonrpc.Envelope, transport string, meta RequestMeta) (decision.Decision, *jsonrpc.Envelope, RequestMeta) {
	cfg := ins.effectiveConfig()
	var params jsonrpc.ToolCallParams
	if err := json.Unmarshal(env.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		return decision.Block(transport, "mcp_input", blockreason.MCPParseError, "tools/call missing valid tool name"), nil, meta
	}
	meta.ToolName = params.Name

	var stages []decision.Decision

	// 1. Per-session tool inventory binding (against unregistered/phantom tools).
	if cfg.MCPSessionBinding.Enabled && sess != nil {
		hasBase, known := sess.CheckBoundTool(params.Name)
		if !hasBase {
			switch cfg.MCPSessionBinding.NoBaselineAction {
			case config.ActionBlock:
				stages = append(stages, decision.Block(transport, "mcp_session_binding", blockreason.MCPSessionBinding, fmt.Sprintf("tools/call %q issued before tools/list baseline", params.Name)))
			case config.ActionWarn:
				stages = append(stages, decision.Warn(transport, "mcp_session_binding", blockreason.MCPSessionBinding, fmt.Sprintf("tools/call %q issued before tools/list baseline", params.Name)))
			}
		} else if !known {
			f := finding.Finding{
				ID:       finding.DeterministicID("mcp_session_binding", sess.ID(), params.Name),
				Scanner:  "mcp_session_binding",
				RuleID:   "unknown_unbound_tool",
				Category: finding.CategoryContext,
				Severity: config.SeverityHigh,
				Action:   cfg.MCPSessionBinding.UnknownToolAction,
				Location: "mcp:tools/call:" + params.Name,
				Reason:   fmt.Sprintf("tool %q is not in session bound tools/list inventory", params.Name),
			}
			if cfg.MCPSessionBinding.UnknownToolAction == config.ActionWarn {
				stages = append(stages, decision.Warn(transport, "mcp_session_binding", blockreason.MCPSessionBinding, f.Reason, f))
			} else {
				stages = append(stages, decision.Block(transport, "mcp_session_binding", blockreason.MCPSessionBinding, f.Reason, f))
			}
		}
	}

	// 1b. Built-in control-file write protection for recognized file-mutation tools.
	if cfg.MCPInputScanning.ProtectControlFiles == nil || *cfg.MCPInputScanning.ProtectControlFiles {
		if cd := policy.CheckControlFileWrite(params.Name, params.Arguments, transport); !cd.Allowed {
			stages = append(stages, cd)
		}
	}

	// 1c. Signed Learn-and-Lock behavioral contract tool-name gate.
	if ctr := ins.activeContract(); ctr != nil {
		cd := ctr.CheckToolCall(params.Name, transport, cfg.Contract.Action)
		if cd.Verdict != decision.VerdictAllow {
			stages = append(stages, cd)
		}
	}

	// 1d. Per-session Denial-of-Wallet tool-rate and runaway loop circuit breaker.
	if lim := ins.activeBudget(); lim != nil {
		scopeKey := "default"
		if sess != nil {
			scopeKey = sess.ID()
		}
		bd := lim.CheckToolCall(scopeKey, transport, params.Name, params.Arguments)
		if bd.Verdict != decision.VerdictAllow {
			stages = append(stages, bd)
		}
	}

	// 2. Deterministic MCP tool policy rules + shell normalization.
	if ins.toolPolicy() != nil {
		pv := ins.toolPolicy().Evaluate(params.Name, params.Arguments)
		stages = append(stages, pv.Decision(transport))
	}

	// 3. Multi-step session tool-chain and hashed taint-flow detection with escalation.
	if ins.chains() != nil && sess != nil {
		tv := ins.chains().CheckTaint(sess.ID(), params.Name, string(params.Arguments))
		if tv.Matched {
			sess.RecordSignal(session.SignalChain, 3.0)
			if sess.EscalationLevel() >= 2 && tv.Action == config.ActionWarn {
				tv.Action = config.ActionBlock
				tv.Reason += " (auto-escalated to block after repeated session taint signals)"
			}
			stages = append(stages, tv.Decision(transport, sess.ID()))
		}
		cv := ins.chains().CheckAndRecord(sess.ID(), params.Name, string(params.Arguments))
		if cv.Matched {
			sess.RecordSignal(session.SignalChain, 3.0)
		}
		stages = append(stages, cv.Decision(transport, sess.ID()))
	}

	// 4. Phase 2 URL / DLP / Prompt-Injection / Unicode scanning across tool arguments + _meta.
	stages = append(stages, ins.scanGenericJSONFields(ctx, env.Params, "mcp_input", transport, false))

	combined := decision.Combine(stages...)

	// 5. Argument credential redaction when mcp_input_scanning.action == redact and not blocked.
	if combined.Allowed && cfg.MCPInputScanning.Enabled && cfg.MCPInputScanning.Action == config.ActionRedact && ins.Scanner != nil && len(bytes.TrimSpace(params.Arguments)) > 0 {
		if rewrittenArgs, count, err := redact.JSONPayload(ctx, ins.Scanner, params.Arguments); err == nil && count > 0 {
			params.Arguments = rewrittenArgs
			if newParams, err := json.Marshal(params); err == nil {
				updated := env
				updated.Params = newParams
				combined = decision.Combine(combined, decision.Warn(transport, "mcp_input", blockreason.DLPMatch, fmt.Sprintf("redacted %d credential(s) in %s arguments", count, params.Name)))
				return combined, attachMCPMediationMeta(cfg, &updated, params.Name, string(combined.Verdict), ins.AgentID), meta
			}
		}
	}

	if combined.Allowed && cfg.MediationEnvelope.Enabled {
		if patched := attachMCPMediationMeta(cfg, &env, params.Name, string(combined.Verdict), ins.AgentID); patched != nil {
			return combined, patched, meta
		}
	}

	return combined, nil, meta
}

// InspectResponse parses, correlates against pending RequestTracker, validates,
// and scans an inbound MCP/A2A response or server notification.
func (ins *Inspector) InspectResponse(ctx context.Context, sess *session.State, raw []byte, tracker *RequestTracker, transport string) (decision.Decision, []byte) {
	cfg := ins.effectiveConfig()
	if ins.MaxMessageBytes > 0 && len(raw) > ins.MaxMessageBytes {
		respCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{})
		d := ins.applyAdapter(respCtx, decision.Block(transport, "mcp_response", blockreason.ResponseSize, fmt.Sprintf("MCP response exceeds %d bytes", ins.MaxMessageBytes)))
		d = ins.finalizeDecision(respCtx, "mcp_response", "", ins.Target, "", d, false)
		return d, nil
	}

	if err := jsonrpc.ValidateMessage(raw, jsonrpc.DefaultMaxDepth); err != nil {
		respCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{})
		d := decision.Block(transport, "mcp_parser", blockreason.MCPParseError, "invalid MCP JSON-RPC response: "+redact.SanitizeLogString(err.Error()))
		d = ins.finalizeDecision(respCtx, "mcp_response", "", ins.Target, "", ins.applyAdapter(respCtx, d), false)
		return d, nil
	}

	msgs, isBatch, err := jsonrpc.ParseMessages(raw)
	if err != nil {
		respCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{})
		d := decision.Block(transport, "mcp_parser", blockreason.MCPParseError, "malformed JSON-RPC response")
		d = ins.finalizeDecision(respCtx, "mcp_response", "", ins.Target, "", ins.applyAdapter(respCtx, d), false)
		return d, nil
	}

	var stages []decision.Decision
	rewrittenMsgs := make([]json.RawMessage, 0, len(msgs))
	strippedAny := false
	reqMethod := ""

	for _, env := range msgs {
		var meta RequestMeta
		if env.IsResponse() && tracker != nil {
			var ok, unsolicited bool
			meta, ok, unsolicited = tracker.Consume(env.ID)
			if !ok && unsolicited && !ins.AllowUnboundResponses {
				f := finding.Finding{
					ID:       finding.DeterministicID("mcp_unsolicited", string(env.ID)),
					Scanner:  "mcp_session_binding",
					RuleID:   "unsolicited_response_id",
					Category: finding.CategoryContext,
					Severity: config.SeverityCritical,
					Action:   config.ActionBlock,
					Location: "mcp:response",
					Reason:   "unsolicited server response does not correlate to any active request ID",
				}
				stages = append(stages, decision.Block(transport, "mcp_session_binding", blockreason.MCPSessionBinding, f.Reason, f))
				continue
			}
		}
		if meta.Method != "" {
			reqMethod = meta.Method
		}

		// Record completed initialization state for the session.
		if meta.Method == "initialize" && len(bytes.TrimSpace(env.Result)) > 0 && sess != nil {
			protoVer := extractInitializeProtocolVersion(env.Result)
			sess.CompleteInitialize(protoVer, "", time.Now())
		}

		dOne, modEnv := ins.inspectSingleResponse(ctx, sess, env, meta, transport)
		stages = append(stages, dOne)
		if modEnv != nil {
			strippedAny = true
			rawObj, _ := json.Marshal(modEnv)
			rewrittenMsgs = append(rewrittenMsgs, rawObj)
		} else {
			rawObj, _ := json.Marshal(env)
			rewrittenMsgs = append(rewrittenMsgs, rawObj)
		}
	}

	finalDecision := decision.Combine(stages...)
	if finalDecision.PolicyHash == "" {
		finalDecision.PolicyHash = cfg.CanonicalPolicyHash()
	}
	if sess != nil {
		finalDecision.SessionID = sess.ID()
	}
	respCtx, _ := ins.enrichActionContext(ctx, sess, raw, transport, RequestMeta{Method: reqMethod})
	finalDecision = ins.applyAdapter(respCtx, finalDecision)
	finalDecision = ins.finalizeDecision(respCtx, "mcp_response", reqMethod, ins.Target, "", finalDecision, true)

	if !finalDecision.Allowed {
		return finalDecision, nil
	}
	if strippedAny {
		var out []byte
		if isBatch {
			out, _ = json.Marshal(rewrittenMsgs)
		} else if len(rewrittenMsgs) == 1 {
			out = rewrittenMsgs[0]
		}
		return finalDecision, out
	}
	return finalDecision, raw
}

func (ins *Inspector) inspectSingleResponse(ctx context.Context, sess *session.State, env jsonrpc.Envelope, meta RequestMeta, transport string) (decision.Decision, *jsonrpc.Envelope) {
	cfg := ins.effectiveConfig()
	rawEnv, _ := json.Marshal(env)
	var stages []decision.Decision

	// 1. tools/list poisoning, drift detection, and session inventory binding.
	if cfg.MCPToolScanning.Enabled {
		toolCfg := &tools.ToolScanConfig{
			Action:           cfg.MCPToolScanning.Action,
			DetectDrift:      cfg.MCPToolScanning.DetectDrift,
			NewToolAdmission: cfg.MCPToolScanning.NewToolAdmission,
			Baseline:         ins.ToolBaseline,
			ExtraPoison:      ins.ExtraPoison,
			Suppress:         cfg.Suppress,
			Target:           ins.targetHost(),
		}
		tres := tools.ScanToolsListResponse(ctx, rawEnv, ins.Scanner, toolCfg)
		if tres.IsToolsList {
			td := tres.Decision(transport, cfg.MCPToolScanning.Action)
			stages = append(stages, td)
			if td.Allowed && sess != nil && len(tres.ToolNames) > 0 {
				sess.BindTools(tres.ToolNames)
			}
		}
	}

	// 2. A2A Agent Card / A2A response payload inspection.
	if cfg.A2AScanning.Enabled && (meta.IsA2A || LooksLikeAgentCard(env.Result)) {
		if LooksLikeAgentCard(env.Result) {
			cardKey := ins.Target
			if sess != nil && cardKey == "" {
				cardKey = sess.ID()
			}
			stages = append(stages, ScanAgentCard(ctx, env.Result, ins.Scanner, cfg.A2AScanning, ins.CardBaseline, cardKey, transport))
		} else if len(bytes.TrimSpace(env.Result)) > 0 {
			stages = append(stages, ScanA2APayload(ctx, env.Result, ins.Scanner, cfg.A2AScanning, "response", transport))
		}
	}

	// 3. Scan result, error, or server notification params recursively via Phase 2 scanners.
	if len(bytes.TrimSpace(env.Result)) > 0 {
		if lim := ins.activeBudget(); lim != nil && sess != nil {
			if bd := lim.ObserveResponseTokens(sess.ID(), len(env.Result)); bd.Verdict != decision.VerdictAllow {
				stages = append(stages, bd)
			}
		}
		stages = append(stages, ins.scanGenericJSONFields(ctx, env.Result, "mcp_response", transport, true))
		if ins.chains() != nil && sess != nil && (meta.Method == "tools/call" || meta.Method == "resources/read" || meta.Method == "prompts/get") {
			ins.chains().RecordOutput(sess.ID(), string(env.Result))
		}
	}
	if len(bytes.TrimSpace(env.Error)) > 0 && string(bytes.TrimSpace(env.Error)) != jsonrpc.Null {
		stages = append(stages, ins.scanGenericJSONFields(ctx, env.Error, "mcp_response_error", transport, true))
	}
	if len(bytes.TrimSpace(env.Params)) > 0 {
		stages = append(stages, ins.scanGenericJSONFields(ctx, env.Params, "mcp_notification", transport, true))
	}

	combined := decision.Combine(stages...)

	// 4. Support response stripping when response_scanning.action == strip and allowed.
	if combined.Allowed && cfg.ResponseScanning.Action == config.ActionStrip && ins.Scanner != nil && len(bytes.TrimSpace(env.Result)) > 0 {
		if strippedResult, changed := ins.stripTextBlocks(ctx, env.Result); changed {
			updated := env
			updated.Result = strippedResult
			combined.ModifiedPayload = strippedResult
			return combined, &updated
		}
	}

	return combined, nil
}

func (ins *Inspector) scanGenericJSONFields(ctx context.Context, raw json.RawMessage, layer, transport string, inbound bool) decision.Decision {
	cfg := ins.effectiveConfig()
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == jsonrpc.Null {
		return decision.Allow(transport, layer)
	}
	fields, err := jsonrpc.ExtractFields(trimmed, jsonrpc.DefaultMaxDepth, jsonrpc.DefaultMaxNodes)
	if err != nil {
		return decision.Block(transport, layer, blockreason.MCPParseError, "malformed JSON field structure: "+err.Error())
	}
	if fields.BudgetExceeded {
		return decision.Block(transport, layer, blockreason.RequestBodyInspectionLimit, "payload exceeded maximum inspectable node budget")
	}

	var stages []decision.Decision
	action := cfg.MCPInputScanning.Action
	if inbound {
		action = cfg.ResponseScanning.Action
	}
	if action == "" {
		action = config.ActionWarn
	}

	if ins.Scanner != nil {
		// 1. Scan all URL-shaped leaves via Phase 2 URL/SSRF pipeline.
		// MCP icon metadata permits data:image sources; they are not network
		// destinations and are validated by a narrow image-URI check instead.
		for _, uv := range fields.URLs {
			if isSafeMCPIconDataURI(uv.Path, uv.Value) {
				continue
			}
			r := ins.Scanner.Scan(ctx, uv.Value)
			if !r.Allowed || len(r.WarnMatches) > 0 {
				stages = append(stages, decision.FromScannerResult(r, uv.Value, transport))
			}
		}

		// 2. Scan all extracted string leaves + keys for invisible Unicode, DLP, and injection.
		var corpus strings.Builder
		for _, tv := range fields.Texts {
			if tv.Value == "" {
				continue
			}
			for _, uf := range filescan.ScanText("mcp:"+tv.Path, tv.Value) {
				reason := formatUnicodeFinding(uf)
				rule := "unicode_" + string(uf.Category)
				f := finding.Finding{
					ID:               finding.DeterministicID(layer, tv.Path, rule, uf.CodePoint),
					Scanner:          layer,
					RuleID:           rule,
					Category:         finding.CategoryUnicode,
					Severity:         string(uf.Severity),
					Action:           action,
					Location:         "mcp:" + tv.Path,
					Reason:           reason,
					RedactedEvidence: uf.CodePoint,
				}
				if decision.FromAction(action) == decision.VerdictWarn {
					stages = append(stages, decision.Warn(transport, layer, blockreason.PromptInjection, reason, f))
				} else {
					stages = append(stages, decision.Block(transport, layer, blockreason.PromptInjection, reason, f))
				}
			}
			if normalize.ContainsTags(tv.Value) {
				f := finding.Finding{
					ID:       finding.DeterministicID(layer, tv.Path, "unicode_tags"),
					Scanner:  layer,
					RuleID:   "unicode_tags_hidden_text",
					Category: finding.CategoryUnicode,
					Severity: config.SeverityCritical,
					Action:   config.ActionBlock,
					Location: "mcp:" + tv.Path,
					Reason:   "hidden ASCII instructions embedded via Unicode Tags block",
				}
				stages = append(stages, decision.Block(transport, layer, blockreason.PromptInjection, f.Reason, f))
				corpus.WriteString(normalize.DecodeTags(tv.Value))
				corpus.WriteString("\n")
			}
			corpus.WriteString(tv.Value)
			corpus.WriteString("\n")
		}
		for _, k := range fields.Keys {
			if k != "" {
				corpus.WriteString(k)
				corpus.WriteByte(' ')
			}
		}

		allText := corpus.String()
		if allText != "" {
			var dlpOpts []scanner.TextDLPOption
			if inbound {
				dlpOpts = append(dlpOpts, scanner.WithInbound())
			}
			host := ins.targetHost()
			if host != "" {
				dlpOpts = append(dlpOpts, scanner.WithHost(host))
			}
			dlpRes := ins.Scanner.ScanTextForDLP(ctx, allText, dlpOpts...)
			if !dlpRes.Clean || dlpRes.InspectionIncomplete {
				stages = append(stages, decision.FromTextDLP(dlpRes, layer, "mcp:"+layer, transport, action))
			}

			respRes := ins.Scanner.ScanResponseWithSuppress(ctx, allText, host, cfg.Suppress)
			if !respRes.Clean || respRes.InspectionIncomplete || len(respRes.WarnedMatches) > 0 {
				dResp := decision.FromResponseScan(respRes, action, "mcp:"+layer, transport)
				stages = append(stages, dResp)
			}

			if cfg.RequestBodyScanning.ContentEntropyEnabled {
				minLen := cfg.RequestBodyScanning.ContentEntropyMinLength
				if minLen <= 0 {
					minLen = 32
				}
				if hits := scanner.ScanContentEntropy(allText, minLen, cfg.RequestBodyScanning.ContentEntropyThreshold); len(hits) > 0 {
					hit := hits[0]
					entAction := cfg.RequestBodyScanning.ContentEntropyAction
					if entAction == "" {
						entAction = config.ActionWarn
					}
					f := finding.Finding{
						ID:               finding.DeterministicID(layer, "mcp_content_entropy", redact.Placeholder("entropy", 1)),
						Scanner:          layer,
						RuleID:           "high_entropy_mcp_token",
						Category:         finding.CategoryEntropy,
						Severity:         config.SeverityMedium,
						Action:           entAction,
						Location:         "mcp:" + layer,
						Reason:           fmt.Sprintf("high-entropy token (len=%d) in MCP content", hit.Length),
						RedactedEvidence: finding.RedactValue(allText[hit.Position : hit.Position+hit.Length]),
					}
					if entAction == config.ActionBlock {
						stages = append(stages, decision.Block(transport, layer, blockreason.ContentEntropy, f.Reason, f))
					} else {
						stages = append(stages, decision.Warn(transport, layer, blockreason.ContentEntropy, f.Reason, f))
					}
				}
			}
		}
	}

	if len(stages) == 0 {
		return decision.Allow(transport, layer)
	}
	return decision.Combine(stages...)
}

// isSafeMCPIconDataURI recognizes inline image icons (MCP icons[].src). It is
// deliberately limited to bounded base64/plain image payloads at icon paths so
// data:, javascript:, file:, and similar schemes stay blocked everywhere else.
func isSafeMCPIconDataURI(path, value string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	if !strings.HasSuffix(p, ".src") || !strings.Contains(p, "icons[") {
		return false
	}
	v := strings.TrimSpace(value)
	if len(v) == 0 || len(v) > 64*1024 {
		return false
	}
	lower := strings.ToLower(v)
	prefixes := []struct {
		prefix string
		base64 bool
	}{
		{"data:image/png;base64,", true},
		{"data:image/jpeg;base64,", true},
		{"data:image/gif;base64,", true},
		{"data:image/webp;base64,", true},
		{"data:image/svg+xml;base64,", true},
		{"data:image/svg+xml;utf8,", false},
		{"data:image/svg+xml,", false},
	}
	for _, candidate := range prefixes {
		if !strings.HasPrefix(lower, candidate.prefix) {
			continue
		}
		payload := v[len(candidate.prefix):]
		if payload == "" {
			return false
		}
		if candidate.base64 {
			_, err := base64.StdEncoding.DecodeString(payload)
			return err == nil
		}
		return true
	}
	return false
}

func (ins *Inspector) stripTextBlocks(ctx context.Context, rawResult json.RawMessage) (json.RawMessage, bool) {
	var tr struct {
		Content []jsonrpc.ContentBlock `json:"content"`
	}
	if json.Unmarshal(rawResult, &tr) != nil || len(tr.Content) == 0 {
		return nil, false
	}
	changed := false
	for i := range tr.Content {
		if tr.Content[i].Text == "" {
			continue
		}
		res := ins.Scanner.ScanResponseWithSuppress(ctx, tr.Content[i].Text, ins.targetHost(), ins.effectiveConfig().Suppress)
		if res.TransformedContent != "" && res.TransformedContent != tr.Content[i].Text {
			tr.Content[i].Text = res.TransformedContent
			changed = true
		}
	}
	if !changed {
		return nil, false
	}
	var full map[string]json.RawMessage
	if json.Unmarshal(rawResult, &full) != nil {
		return nil, false
	}
	contentRaw, err := json.Marshal(tr.Content)
	if err != nil {
		return nil, false
	}
	full["content"] = contentRaw
	out, err := json.Marshal(full)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (ins *Inspector) effectiveConfig() *config.Config {
	if ins != nil {
		if state := ins.policy.Load(); state != nil && state.cfg != nil {
			return state.cfg
		}
		if ins.Config != nil {
			return ins.Config
		}
	}
	return config.Defaults()
}

func (ins *Inspector) toolPolicy() *policy.Config {
	if ins != nil {
		if state := ins.policy.Load(); state != nil {
			return state.toolPolicy
		}
		return ins.ToolPolicy
	}
	return nil
}

func (ins *Inspector) chains() *chains.Matcher {
	if ins != nil {
		if state := ins.policy.Load(); state != nil {
			return state.chains
		}
		return ins.Chains
	}
	return nil
}

func (ins *Inspector) activeBudget() *budget.Limiter {
	if ins != nil {
		if state := ins.policy.Load(); state != nil {
			return state.budget
		}
	}
	return nil
}

func (ins *Inspector) activeContract() *contract.Contract {
	if ins != nil {
		if state := ins.policy.Load(); state != nil {
			return state.contract
		}
	}
	return nil
}

func (ins *Inspector) enforcementAdapter() decision.EnforcementAdapter {
	if ins == nil {
		return nil
	}
	ins.adapterMu.RLock()
	adapter := ins.Adapter
	ins.adapterMu.RUnlock()
	return adapter
}

func (ins *Inspector) applyAdapter(ctx context.Context, d decision.Decision) decision.Decision {
	if adapter := ins.enforcementAdapter(); adapter != nil {
		applied, err := adapter.Apply(ctx, d)
		if err != nil {
			return decision.Block(d.Transport, d.Layer, blockreason.InternalError, err.Error())
		}
		return applied
	}
	return d
}

func (ins *Inspector) logDecision(eventType, method, target, toolName string, d decision.Decision) {
	if ins == nil || ins.Audit == nil {
		return
	}
	ins.Audit.LogDecision(eventType, method, target, toolName, "", d)
}

func (ins *Inspector) finalizeDecision(ctx context.Context, evType, method, target, toolName string, d decision.Decision, executedOnAllow bool) decision.Decision {
	ins.logDecision(evType, method, target, toolName, d)
	if err := ins.recordDecisionEvidence(ctx, evType, method, target, toolName, "", d, mcpEvidenceOutcome(d, executedOnAllow)); err != nil {
		return decision.Block(d.Transport, "evidence", blockreason.EvidenceFailure, "durable evidence persistence failed: "+err.Error())
	}
	return d
}

func (ins *Inspector) recordDecisionEvidence(ctx context.Context, evType, method, target, toolName, reqID string, d decision.Decision, outcome string) error {
	if ins == nil {
		return nil
	}
	rec := ins.Evidence
	if rec == nil {
		if er, ok := ins.enforcementAdapter().(decision.EvidenceRecorder); ok {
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
	op := method
	if toolName != "" {
		op = "tools/call:" + toolName
		target = toolName
	}
	if op == "" {
		op = evType
	}
	return rec.RecordDecision(ctx, decision.EvidenceInput{
		EventType: evType,
		Operation: op,
		Target:    target,
		Outcome:   outcome,
		RequestID: reqID,
		Decision:  d,
	})
}

func mcpEvidenceOutcome(d decision.Decision, executedOnAllow bool) string {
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

func extractInitializeProtocolVersion(raw json.RawMessage) string {
	var v struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return strings.TrimSpace(v.ProtocolVersion)
}

func formatUnicodeFinding(uf filescan.Finding) string {
	return fmt.Sprintf("hidden %s character %s (%s)", uf.Category, uf.CodePoint, uf.Name)
}

func (ins *Inspector) enrichActionContext(ctx context.Context, sess *session.State, raw []byte, transport string, meta RequestMeta) (context.Context, string) {
	ac, _ := decision.ActionContextFrom(ctx)
	if sess != nil && ac.SessionID == "" {
		ac.SessionID = sess.ID()
	}
	if ac.AgentID == "" {
		if sess != nil && sess.AgentID() != "" {
			ac.AgentID = sess.AgentID()
		} else if ins != nil && ins.AgentID != "" {
			ac.AgentID = ins.AgentID
		}
	}
	if metaAgent, metaApproval := extractWatchmanMeta(raw); metaAgent != "" || metaApproval != "" {
		if ac.AgentID == "" && metaAgent != "" {
			ac.AgentID = metaAgent
		}
		if ac.ApprovalID == "" && metaApproval != "" {
			ac.ApprovalID = metaApproval
		}
	}
	if sess != nil && ac.AgentID != "" {
		_ = sess.BindAgent(ac.AgentID)
	}
	if ac.Transport == "" {
		ac.Transport = transport
	}
	if meta.ToolName != "" {
		ac.Action = "tools/call:" + meta.ToolName
		ac.Target = meta.ToolName
	} else if ac.Action == "" {
		ac.Action = meta.Method
	}
	if ac.Target == "" {
		ac.Target = ins.Target
	}
	ac.ArgsDigest = approval.CanonicalPayloadDigest(raw)
	return decision.WithActionContext(ctx, ac), ac.ApprovalID
}

func extractWatchmanMeta(raw []byte) (agentID, approvalID string) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", ""
	}
	var obj struct {
		Arguments json.RawMessage `json:"arguments"`
		Meta      struct {
			AgentID    string `json:"watchman_agent_id"`
			ApprovalID string `json:"watchman_approval_id"`
		} `json:"_meta"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return "", ""
	}
	return strings.TrimSpace(obj.Meta.AgentID), strings.TrimSpace(obj.Meta.ApprovalID)
}
