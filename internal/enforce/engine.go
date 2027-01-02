// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package enforce implements Watchman's unified Phase 4 enforcement engine,
// combining KillSwitch, Containment, Policy/Scanner BLOCK evaluation,
// single-use REQUIRE_APPROVAL authorization, and WARN/ALLOW verdicts under a
// single strict monotonic precedence order across all transports.
//
// Precedence (highest to lowest):
//  1. KILL_SWITCH
//  2. CONTAIN
//  3. BLOCK
//  4. REQUIRE_APPROVAL
//  5. WARN
//  6. ALLOW
//
// A stricter verdict NEVER degrades to ALLOW, and immutable safety-floor
// blocks (SSRF metadata, DNS rebinding, parse errors, immutable DLP) cannot
// be overridden by enforce=false or approval grants.
package enforce

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/approval"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/budget"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/containment"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/telemetry"
)

// Options configures a unified enforcement Engine.
type Options struct {
	KillSwitch  *killswitch.Controller
	Containment *containment.Manager
	Approvals   *approval.Manager
	Sessions    *session.Store
	Audit       *audit.Logger
	Recorder    *flightrecorder.Recorder
	Scanner     *scanner.Scanner
	Forwarder   EvidenceForwarder
	Telemetry   *telemetry.Telemetry
}

// EvidenceForwarder forwards recorded entries to independent remote evidence
// sinks. Policy reports "best_effort" or "fail_closed" for failure handling.
type EvidenceForwarder interface {
	SubmitEntry(ctx context.Context, entry flightrecorder.Entry) error
	Policy() string
	Close(ctx context.Context) error
}

// Engine implements decision.EnforcementAdapter over Watchman's KillSwitch,
// Containment, and Approval controls cleanly without duplicating scanners.
type Engine struct {
	cfgPtr        atomic.Pointer[config.Config]
	budgetPtr     atomic.Pointer[budget.Limiter]
	reloadMu      sync.Mutex
	KillSwitch    *killswitch.Controller
	Containment   *containment.Manager
	Approvals     *approval.Manager
	Sessions      *session.Store
	Audit         *audit.Logger
	Recorder      *flightrecorder.Recorder
	Scanner       *scanner.Scanner
	Forwarder     EvidenceForwarder
	Telemetry     *telemetry.Telemetry
	ownsRecorder  bool
	ownsForward   bool
	ownsTelemetry bool
	reaperMu      sync.Mutex
	ownsReaper    bool
	closeOnce     sync.Once
}

type engineEvidenceHook struct {
	engine *Engine
}

func (h *engineEvidenceHook) RecordDecision(ctx context.Context, ev decision.EvidenceInput) error {
	if h == nil || h.engine == nil {
		return nil
	}
	return h.engine.RecordDecision(ctx, ev)
}

// New constructs a unified enforcement Engine from cfg and optional injected subsystems.
func New(cfg *config.Config, opts Options) (*Engine, error) {
	if cfg == nil {
		cfg = config.Defaults()
	}
	conns := killswitch.NewConnRegistry()
	if opts.KillSwitch != nil && opts.KillSwitch.ConnRegistry() != nil {
		conns = opts.KillSwitch.ConnRegistry()
	}

	e := &Engine{
		Audit:   opts.Audit,
		Scanner: opts.Scanner,
	}
	e.cfgPtr.Store(cfg)

	if opts.Recorder != nil {
		e.Recorder = opts.Recorder
	} else {
		eff := cfg.EffectiveEvidence()
		if eff.Enabled && strings.TrimSpace(eff.StoragePath) != "" {
			rec, err := flightrecorder.Open(flightrecorder.Config{
				Dir:                eff.StoragePath,
				SigningKeyPath:     eff.SigningKeyPath,
				CheckpointInterval: eff.CheckpointInterval,
				SignCheckpoints:    eff.SignCheckpoints,
				MaxEntriesPerFile:  eff.MaxEntriesPerFile,
				RetentionDays:      eff.RetentionDays,
				MaxStorageBytes:    eff.MaxStorageBytes,
				FsyncPolicy:        eff.FsyncPolicy,
				Scanner:            opts.Scanner,
			})
			if err != nil {
				return nil, fmt.Errorf("initialize flight recorder: %w", err)
			}
			e.Recorder = rec
			e.ownsRecorder = true
		}
	}

	e.Telemetry = opts.Telemetry
	if e.Telemetry == nil {
		tel, terr := telemetry.FromConfig(cfg)
		if terr != nil {
			return nil, fmt.Errorf("initialize telemetry: %w", terr)
		}
		if tel != nil {
			e.Telemetry = tel
			e.ownsTelemetry = true
		}
	}

	if e.Telemetry != nil {
		if terr := e.Telemetry.Start(); terr != nil {
			_ = e.Close()
			return nil, fmt.Errorf("start telemetry: %w", terr)
		}
		e.Telemetry.Emit(telemetry.Event{
			Category: telemetry.CategorySystem,
			Level:    telemetry.LevelInfo,
			Event:    "telemetry_started",
		})
	}

	e.Forwarder = opts.Forwarder
	if e.Forwarder == nil && cfg.Evidence.Remote.Enabled {
		var metrics []remote.Metrics
		if e.Telemetry != nil {
			metrics = append(metrics, e.Telemetry)
		}
		fwd, ferr := remote.FromConfig(cfg, metrics...)
		if ferr != nil {
			_ = e.Close()
			return nil, fmt.Errorf("initialize remote evidence forwarder: %w", ferr)
		}
		if fwd != nil {
			e.Forwarder = fwd
			e.ownsForward = true
		}
	}

	hook := &engineEvidenceHook{engine: e}

	ks := opts.KillSwitch
	if ks == nil {
		ks = killswitch.New(cfg, killswitch.Options{
			ConnRegistry: conns,
			Audit:        opts.Audit,
			Evidence:     hook,
		})
	}
	ct := opts.Containment
	if ct == nil {
		ct = containment.New(cfg, containment.Options{
			ConnRegistry: conns,
			Audit:        opts.Audit,
			Evidence:     hook,
		})
	}
	ap := opts.Approvals
	if ap == nil {
		var err error
		ap, err = approval.New(cfg.Approvals, approval.Options{
			Audit:    opts.Audit,
			Evidence: hook,
		})
		if err != nil {
			_ = e.Close()
			return nil, err
		}
	}
	ss := opts.Sessions
	if ss == nil {
		maxS := cfg.SessionProfiling.MaxSessions
		if maxS < cfg.MCPSessionBinding.MaxSessions {
			maxS = cfg.MCPSessionBinding.MaxSessions
		}
		if maxS <= 0 {
			maxS = 256
		}
		ttl := time.Duration(cfg.SessionProfiling.SessionTTLMinutes) * time.Minute
		ss = session.NewStore(session.StoreOptions{MaxSessions: maxS, TTL: ttl})
	}

	e.KillSwitch = ks
	e.Containment = ct
	e.Approvals = ap
	e.Sessions = ss
	e.budgetPtr.Store(budget.New(cfg.Budget))
	return e, nil
}

// StartSessionReaper starts background TTL reaping on the engine's session
// store using session_profiling.cleanup_interval_seconds. Calling Close stops
// and awaits the reaper goroutine cleanly.
func (e *Engine) StartSessionReaper(ctx context.Context) {
	if e == nil || e.Sessions == nil || ctx == nil {
		return
	}
	interval := time.Duration(e.Config().SessionProfiling.CleanupIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = time.Minute
	}
	e.reaperMu.Lock()
	e.ownsReaper = true
	e.reaperMu.Unlock()
	e.Sessions.StartReaper(ctx, interval)
}

// Close closes any flight recorder, telemetry, forwarder, or session reaper owned by Engine cleanly.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	var closeErr error
	e.closeOnce.Do(func() {
		e.reaperMu.Lock()
		stopReaper := e.ownsReaper
		e.ownsReaper = false
		e.reaperMu.Unlock()
		if stopReaper && e.Sessions != nil {
			e.Sessions.StopReaper()
		}
		if e.ownsForward && e.Forwarder != nil {
			drain := 10 * time.Second
			if e.cfgPtr.Load() != nil {
				if secs := e.cfgPtr.Load().Evidence.Remote.DrainTimeoutSeconds; secs > 0 {
					drain = time.Duration(secs) * time.Second
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), drain)
			if ferr := e.Forwarder.Close(ctx); ferr != nil {
				closeErr = ferr
			}
			cancel()
		}
		if e.ownsTelemetry && e.Telemetry != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if terr := e.Telemetry.Close(ctx); terr != nil && closeErr == nil {
				closeErr = terr
			}
			cancel()
		}
		if e.ownsRecorder && e.Recorder != nil {
			if rerr := e.Recorder.Close(); rerr != nil && closeErr == nil {
				closeErr = rerr
			}
		}
	})
	return closeErr
}

// Config returns the active configuration snapshot.
func (e *Engine) Config() *config.Config {
	if e == nil {
		return config.Defaults()
	}
	if cfg := e.cfgPtr.Load(); cfg != nil {
		return cfg
	}
	return config.Defaults()
}

// UpdateConfig hot-reloads configuration across Engine, KillSwitch, and
// Containment. Invalid configurations are ignored so enforcement never
// weakens silently; callers that need the error use UpdateConfigChecked.
func (e *Engine) UpdateConfig(cfg *config.Config) {
	_ = e.UpdateConfigWithActor(cfg, "runtime", "configuration reload")
}

// UpdateConfigChecked validates and atomically applies a reload candidate. On
// any validation, persistence, or preflight failure the previous policy remains
// active, pending approvals are only invalidated after a successful policy
// change, and the failure is audited without configuration secrets.
func (e *Engine) UpdateConfigChecked(cfg *config.Config) error {
	return e.UpdateConfigWithActor(cfg, "runtime", "configuration reload")
}

// UpdateConfigWithActor performs a serialized, validated policy reload and
// attributes the policy change audit event to actor.
func (e *Engine) UpdateConfigWithActor(cfg *config.Config, actor, reason string) error {
	if e == nil {
		return fmt.Errorf("enforce: nil engine")
	}
	if cfg == nil {
		return fmt.Errorf("enforce: nil config")
	}
	if strings.TrimSpace(actor) == "" {
		actor = "runtime"
	}
	if strings.TrimSpace(reason) == "" {
		reason = "configuration reload"
	}
	candidate := cfg.Clone()
	if candidate == nil {
		return fmt.Errorf("enforce: nil config")
	}
	oldCfg := e.Config()
	oldHash := oldCfg.CanonicalPolicyHash()
	if err := candidate.Validate(); err != nil {
		e.recordPolicyConfigAudit("policy_config_rejected", oldCfg, oldHash, "", actor, reason, err.Error(), decision.VerdictBlock)
		return err
	}
	newHash := candidate.CanonicalPolicyHash()

	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	if e.KillSwitch != nil {
		e.KillSwitch.PrepareReload(candidate)
	}
	abort := func(err error) error {
		if e.KillSwitch != nil {
			e.KillSwitch.AbortReload()
		}
		e.recordPolicyConfigAudit("policy_config_reload_failed", oldCfg, oldHash, newHash, actor, reason, err.Error(), decision.VerdictBlock)
		return err
	}

	policyChanged := oldHash != newHash
	if e.Approvals != nil {
		if err := e.Approvals.UpdateConfig(candidate.Approvals, policyChanged, newHash, reason); err != nil {
			return abort(err)
		}
	}

	// Persist the success audit/evidence record before swapping active policy.
	// Under evidence fail_closed this aborts the reload before any policy swap;
	// expired stale approvals above are fail-closed and never weaken enforcement.
	if err := e.recordPolicyConfigAudit("policy_config_updated", candidate, oldHash, newHash, actor, reason, "security policy configuration updated", decision.VerdictAllow); err != nil {
		return abort(err)
	}

	e.cfgPtr.Store(candidate)
	e.budgetPtr.Store(budget.New(candidate.Budget))
	if e.KillSwitch != nil {
		e.KillSwitch.Reload(candidate)
	}
	if e.Containment != nil {
		e.Containment.UpdateConfig(candidate)
	}
	return nil
}

func (e *Engine) recordPolicyConfigAudit(eventType string, cfg *config.Config, oldHash, newHash, actor, reason, summary string, verdict decision.Verdict) error {
	if e == nil {
		return nil
	}
	mode := ""
	enforce := true
	if cfg != nil {
		mode = cfg.Mode
		enforce = cfg.EnforceEnabled()
	}
	msg := fmt.Sprintf("actor=%s mode=%s enforce=%t reason=%s old_policy_hash=%s new_policy_hash=%s detail=%s",
		redact.SanitizeLogString(actor), redact.SanitizeLogString(mode), enforce,
		redact.SanitizeLogString(reason), redact.SanitizeLogString(oldHash), redact.SanitizeLogString(newHash),
		redact.SanitizeLogString(summary))
	logAudit := func() {
		if e.Audit != nil {
			e.Audit.Log(audit.Event{
				Type:       eventType,
				Verdict:    verdict,
				Layer:      "policy_config",
				ReasonCode: blockreason.RequestPolicy,
				Target:     "security_policy",
				Message:    msg,
			})
		}
	}
	d := decision.Decision{
		Verdict:    verdict,
		Allowed:    verdict == decision.VerdictAllow || verdict == decision.VerdictWarn,
		Layer:      "policy_config",
		ReasonCode: blockreason.RequestPolicy,
		Summary:    msg,
		Transport:  "control_plane",
		PolicyHash: newHash,
		Metadata: map[string]string{
			decision.MetaAction:    eventType,
			decision.MetaTarget:    "security_policy",
			"actor":                redact.SanitizeLogString(actor),
			"old_policy_hash":      oldHash,
			"new_policy_hash":      newHash,
			"policy_reload_reason": redact.SanitizeLogString(reason),
		},
	}
	if d.PolicyHash == "" {
		d.PolicyHash = oldHash
	}
	if verdict != decision.VerdictAllow {
		d.Verdict = decision.VerdictBlock
		d.Allowed = false
	}
	outcome := string(receipt.OutcomeExecuted)
	if verdict != decision.VerdictAllow {
		outcome = string(receipt.OutcomeBlocked)
	}
	if e.Recorder == nil {
		logAudit()
		return nil
	}
	err := e.RecordDecision(context.Background(), decision.EvidenceInput{
		EventType: eventType,
		Category:  string(receipt.CategoryPolicyEnforce),
		Operation: eventType,
		Target:    "security_policy",
		Outcome:   outcome,
		Decision:  d,
	})
	if verdict == decision.VerdictAllow && err != nil {
		// Do not claim success in audit when fail_closed evidence could not persist.
		return err
	}
	logAudit()
	return err
}

// ConnRegistry returns the shared active connection teardown registry.
func (e *Engine) ConnRegistry() *killswitch.ConnRegistry {
	if e == nil || e.KillSwitch == nil {
		return nil
	}
	return e.KillSwitch.ConnRegistry()
}

// Apply evaluates the unified Phase 4 enforcement contract for d and ctx.
func (e *Engine) Apply(ctx context.Context, d decision.Decision) (out decision.Decision, err error) {
	started := time.Now()
	if e != nil && e.Telemetry != nil {
		defer func() {
			e.Telemetry.ObserveDecision(out, time.Since(started))
			if e.Sessions != nil {
				e.Telemetry.SetActiveSessions(e.Sessions.Count())
			}
		}()
	}
	if ctx != nil && ctx.Err() != nil {
		return decision.Block(d.Transport, d.Layer, blockreason.InternalError, "request context cancelled"), ctx.Err()
	}
	if e == nil {
		// Fail closed if adapter invoked with nil receiver when already non-allowed.
		return d, nil
	}

	cfg := e.Config()
	ac, _ := decision.ActionContextFrom(ctx)

	sessID := firstNonEmpty(d.SessionID, ac.SessionID)
	agentID := firstNonEmpty(d.Metadata[decision.MetaAgentID], ac.AgentID)
	transport := firstNonEmpty(d.Transport, ac.Transport)
	action := firstNonEmpty(d.Metadata[decision.MetaAction], ac.Action)
	target := firstNonEmpty(d.Metadata[decision.MetaTarget], ac.Target)
	argsDigest := firstNonEmpty(d.Metadata[decision.MetaArgsDigest], ac.ArgsDigest)
	approvalID := firstNonEmpty(d.Metadata[decision.MetaApprovalID], ac.ApprovalID)
	// Policy hash is always derived from the active authoritative config so an
	// untrusted caller cannot spoof it to bypass approval binding.
	policyHash := cfg.CanonicalPolicyHash()

	d.SessionID = sessID
	d.Transport = transport
	d.PolicyHash = policyHash

	// Resolve session agent identity consistently if session exists in Store.
	var sessState *session.State
	if e.Sessions != nil && sessID != "" {
		if s, ok := e.Sessions.Get(sessID); ok {
			sessState = s
			if agentID == "" {
				agentID = s.AgentID()
			} else if err := s.BindAgent(agentID); err != nil {
				blk := decision.Block(transport, "session_binding", blockreason.MCPSessionBinding, "session bound to conflicting agent identity")
				blk.SessionID = sessID
				blk.PolicyHash = policyHash
				blk.SetMeta(decision.MetaAgentID, agentID)
				return blk, nil
			}
		}
	}
	if agentID != "" {
		d.SetMeta(decision.MetaAgentID, agentID)
	}

	// 1. Precedence 1: KILL_SWITCH (global, agent, session) cannot be overridden.
	if e.KillSwitch != nil && !ac.ExplicitAdmin {
		ksDec := e.KillSwitch.Evaluate(sessID, agentID)
		if ksDec.Active {
			out := decision.KillSwitch(transport, "killswitch", ksDec.Source, ksDec.Message)
			out.SessionID = sessID
			out.PolicyHash = policyHash
			out.Findings = d.Findings
			out.Guidance = d.Guidance
			if agentID != "" {
				out.SetMeta(decision.MetaAgentID, agentID)
			}
			e.logEnforcedBlock("killswitch_blocked", action, target, d.Metadata, out)
			return out, nil
		}
	}
	if d.Verdict == decision.VerdictKillSwitch {
		d.Allowed = false
		return d, nil
	}

	// 2. Precedence 2: CONTAIN (session or agent across all transports).
	if e.Containment != nil && !ac.ExplicitAdmin {
		cRes := e.Containment.Check(sessID, agentID, transport, action, target)
		if cRes.Blocked {
			out := decision.Contain(transport, "containment", cRes.Tier, cRes.Reason, d.Findings...)
			out.SessionID = sessID
			out.PolicyHash = policyHash
			out.Guidance = d.Guidance
			if agentID != "" {
				out.SetMeta(decision.MetaAgentID, agentID)
			}
			e.logEnforcedBlock("containment_blocked", action, target, d.Metadata, out)
			return out, nil
		}
	}
	if d.Verdict == decision.VerdictContain {
		d.Allowed = false
		return d, nil
	}

	// 2b. Per-session/per-agent Denial-of-Wallet budget check across all transports.
	if lim := e.budgetPtr.Load(); lim != nil && !ac.ExplicitAdmin {
		scopeKey := firstNonEmpty(sessID, agentID, "default")
		bd := lim.CheckRequest(scopeKey, transport, len(target))
		if !bd.Allowed {
			bd.SessionID = sessID
			bd.PolicyHash = policyHash
			if agentID != "" {
				bd.SetMeta(decision.MetaAgentID, agentID)
			}
			e.logEnforcedBlock("budget_exceeded", action, target, d.Metadata, bd)
			return bd, nil
		}
		if bd.Verdict == decision.VerdictWarn {
			d = decision.Combine(d, bd)
		}
	}

	// 3. Guard against malformed or unsupported verdict claims. Unknown verdicts
	// and non-allowed ALLOW claims always fail closed to BLOCK.
	if !decision.IsKnownVerdict(d.Verdict) {
		d.Verdict = decision.VerdictBlock
		d.Allowed = false
		if d.ReasonCode == "" {
			d.ReasonCode = blockreason.InternalError
		}
		if d.Summary == "" {
			d.Summary = "unsupported enforcement verdict failed closed"
		}
	}
	if !d.Allowed && d.Verdict == decision.VerdictAllow {
		d.Verdict = decision.VerdictBlock
		if d.ReasonCode == "" {
			d.ReasonCode = blockreason.InternalError
		}
	}

	immutable, topSeverity := inspectFindings(d.Findings)
	nonDowngradable := immutable ||
		d.ReasonCode == blockreason.SSRFMetadata ||
		d.ReasonCode == blockreason.SSRFDNSRebind ||
		d.ReasonCode == blockreason.MCPParseError ||
		d.ReasonCode == blockreason.ApprovalReplay ||
		d.ReasonCode == blockreason.ApprovalExpired ||
		d.ReasonCode == blockreason.ApprovalMismatch

	// 4. Precedence 3: BLOCK (never accidentally downgrade BLOCK -> ALLOW).
	if d.Verdict == decision.VerdictBlock {
		if cfg.Enforce != nil && !*cfg.Enforce && !nonDowngradable {
			d.Verdict = decision.VerdictWarn
			d.Allowed = true
			return d, nil
		}
		d.Allowed = false
		if e.Containment != nil && sessState != nil && !ac.ExplicitAdmin {
			fp := findingFingerprint(d)
			_, _ = e.Containment.RecordBlockSignal(sessState, agentID, fp, topSeverity, d.Summary)
		}
		return d, nil
	}

	// 5. Precedence 4: REQUIRE_APPROVAL (strict single-use cryptographic binding).
	if d.Verdict == decision.VerdictRequireApproval {
		if e.Approvals == nil {
			d.Allowed = false
			d.ReasonCode = blockreason.ApprovalRequired
			return d, nil
		}
		binding := approval.Binding{
			SessionID:  sessID,
			AgentID:    agentID,
			Transport:  transport,
			Action:     action,
			Target:     target,
			ArgsDigest: argsDigest,
			PolicyHash: policyHash,
		}
		out, err := e.Approvals.EvaluateAndConsume(binding, approvalID, d.Summary)
		if err != nil || !out.Approved {
			res := decision.RequireApproval(transport, firstNonEmpty(d.Layer, "approval"), firstNonEmpty(out.Summary, d.Summary), d.Findings...)
			res.SessionID = sessID
			res.PolicyHash = policyHash
			res.Guidance = d.Guidance
			if agentID != "" {
				res.SetMeta(decision.MetaAgentID, agentID)
			}
			// Never expose ConfirmCode onto wire responses or Decision metadata.
			if out.Record.ID != "" {
				res.SetMeta(decision.MetaApprovalID, out.Record.ID)
			}
			if out.ReasonCode != "" {
				res.ReasonCode = out.ReasonCode
			}
			return res, nil
		}

		// Re-check emergency kill switch & hard containment immediately before authorizing.
		if e.KillSwitch != nil {
			if ksDec := e.KillSwitch.Evaluate(sessID, agentID); ksDec.Active {
				ksOut := decision.KillSwitch(transport, "killswitch", ksDec.Source, ksDec.Message)
				ksOut.SessionID = sessID
				ksOut.PolicyHash = policyHash
				return ksOut, nil
			}
		}
		if e.Containment != nil {
			if cRes := e.Containment.Check(sessID, agentID, transport, action, target); cRes.Blocked {
				cOut := decision.Contain(transport, "containment", cRes.Tier, cRes.Reason, d.Findings...)
				cOut.SessionID = sessID
				cOut.PolicyHash = policyHash
				return cOut, nil
			}
		}

		approved := decision.Decision{
			Verdict:         decision.VerdictAllow,
			Allowed:         true,
			Layer:           firstNonEmpty(d.Layer, "approval"),
			Summary:         "authorized by single-use operator approval " + out.Record.ID,
			Transport:       transport,
			SessionID:       sessID,
			PolicyHash:      policyHash,
			Findings:        d.Findings,
			Guidance:        d.Guidance,
			ModifiedPayload: d.ModifiedPayload,
			Metadata:        map[string]string{decision.MetaApprovalID: out.Record.ID, decision.MetaApprover: out.Record.Approver},
		}
		if len(d.Findings) > 0 {
			approved.Verdict = decision.VerdictWarn
		}
		if agentID != "" {
			approved.SetMeta(decision.MetaAgentID, agentID)
		}
		return approved, nil
	}

	// 6. Precedence 5 & 6: WARN / ALLOW.
	if d.Verdict == decision.VerdictWarn {
		d.Allowed = true
		return d, nil
	}
	if sessState != nil && d.Verdict == decision.VerdictAllow {
		sessState.RecordClean(0.5)
	}
	d.Allowed = true
	return d, nil
}

// AuthorizeHTTPRequest evaluates KillSwitch (honoring non-proxied health/admin separation)
// and runtime Containment before HTTP request parsing or dialing occurs.
func (e *Engine) AuthorizeHTTPRequest(r *http.Request, sessID, agentID, transport string) (decision.Decision, bool) {
	if e == nil {
		return decision.Allow(transport, "enforce"), true
	}
	cfg := e.Config()
	reqCtx := context.Background()
	reqMethod, reqTarget, reqID := "", "", ""
	if r != nil {
		reqCtx = r.Context()
		reqMethod = r.Method
		if r.URL != nil {
			reqTarget = r.URL.String()
		}
		if reqTarget == "" {
			reqTarget = r.Host
		}
		reqID = r.Header.Get("X-Request-Id")
	}
	if e.KillSwitch != nil {
		if ks := e.KillSwitch.IsActiveHTTP(r, sessID, agentID); ks.Active {
			d := decision.KillSwitch(transport, "killswitch", ks.Source, ks.Message)
			d.SessionID = sessID
			d.PolicyHash = cfg.CanonicalPolicyHash()
			if agentID != "" {
				d.SetMeta(decision.MetaAgentID, agentID)
			}
			e.logEnforcedBlock("killswitch_http_blocked", reqMethod, reqTarget, d.Metadata, d)
			_ = e.RecordDecision(reqCtx, decision.EvidenceInput{
				EventType: "killswitch_http_blocked",
				Operation: reqMethod,
				Target:    reqTarget,
				Outcome:   string(receipt.OutcomeKillSwitched),
				RequestID: reqID,
				Decision:  d,
			})
			return d, false
		}
	}
	if e.Containment != nil {
		if cr := e.Containment.Check(sessID, agentID, transport, reqMethod, reqTarget); cr.Blocked {
			d := decision.Contain(transport, "containment", cr.Tier, cr.Reason)
			d.SessionID = sessID
			d.PolicyHash = cfg.CanonicalPolicyHash()
			if agentID != "" {
				d.SetMeta(decision.MetaAgentID, agentID)
			}
			e.logEnforcedBlock("containment_http_blocked", reqMethod, reqTarget, d.Metadata, d)
			_ = e.RecordDecision(reqCtx, decision.EvidenceInput{
				EventType: "containment_http_blocked",
				Operation: reqMethod,
				Target:    reqTarget,
				Outcome:   string(receipt.OutcomeContained),
				RequestID: reqID,
				Decision:  d,
			})
			return d, false
		}
	}
	return decision.Allow(transport, "enforce"), true
}

// AuthorizeTunnel checks KillSwitch and Containment inside active CONNECT or WS relays.
func (e *Engine) AuthorizeTunnel(clientIP, sessID, agentID, transport, action, target string) decision.Decision {
	if e == nil {
		return decision.Allow(transport, "enforce")
	}
	cfg := e.Config()
	if e.KillSwitch != nil {
		if ks := e.KillSwitch.IsActiveForIP(clientIP, sessID, agentID); ks.Active {
			d := decision.KillSwitch(transport, "killswitch", ks.Source, ks.Message)
			d.SessionID = sessID
			d.PolicyHash = cfg.CanonicalPolicyHash()
			return d
		}
	}
	if e.Containment != nil {
		if cr := e.Containment.Check(sessID, agentID, transport, action, target); cr.Blocked {
			d := decision.Contain(transport, "containment", cr.Tier, cr.Reason)
			d.SessionID = sessID
			d.PolicyHash = cfg.CanonicalPolicyHash()
			return d
		}
	}
	return decision.Allow(transport, "enforce")
}

// RecordDecision converts ev into a redacted, hashed, optionally Ed25519-signed
// security receipt and persists it in the Engine's flight recorder respecting
// recording_policy and fail_policy.
func (e *Engine) RecordDecision(ctx context.Context, ev decision.EvidenceInput) error {
	if e == nil || e.Recorder == nil {
		return nil
	}
	cfg := e.Config()
	eff := cfg.EffectiveEvidence()
	if !shouldRecordEvidence(eff, ev) {
		return nil
	}
	d := ev.Decision
	if d.PolicyHash == "" {
		d.PolicyHash = cfg.CanonicalPolicyHash()
	}
	d.Summary = evidenceSummaryWithStreamMeta(d.Summary, d.Metadata)
	rec, err := receipt.FromDecision(ctx, d, receipt.ActionCategory(ev.Category), ev.Operation, ev.Target, receipt.Outcome(ev.Outcome), "", e.Scanner)
	if err != nil {
		e.logEvidenceError(ev.Decision.Transport, ev.RequestID, err)
		if eff.FailPolicy == config.EvidenceFailClosed {
			return err
		}
		return nil
	}
	entry, aerr := e.Recorder.AppendReceipt(rec)
	if aerr == nil && e.Telemetry != nil {
		e.Telemetry.RecordEvidence(string(rec.Verdict))
	}
	if aerr != nil {
		e.logEvidenceError(ev.Decision.Transport, ev.RequestID, aerr)
		if eff.FailPolicy == config.EvidenceFailClosed {
			return fmt.Errorf("%s: %w", blockreason.EvidenceFailure, aerr)
		}
		return nil
	}
	if e.Forwarder == nil {
		return nil
	}
	if ferr := e.Forwarder.SubmitEntry(ctx, entry); ferr != nil {
		e.logEvidenceError(ev.Decision.Transport, ev.RequestID, ferr)
		// Emergency containment and kill switch keep fail-safe precedence: a
		// remote delivery failure never prevents an emergency stop.
		emergency := ev.Decision.Verdict == decision.VerdictKillSwitch || ev.Decision.Verdict == decision.VerdictContain
		if e.Forwarder.Policy() == remote.PolicyFailClosed && !emergency {
			primary := fmt.Errorf("%s: %w", blockreason.EvidenceFailure, ferr)
			if entry.Receipt.Outcome != receipt.OutcomeAllowed {
				return primary
			}
			// The operation was allowed locally, but fail_closed now blocks it because
			// remote evidence delivery failed. Append a signed correction receipt for
			// the same operation so the final signed record cannot be read as allowed.
			if cerr := e.finalizeBlockedEvidence(ctx, entry.Receipt, ferr); cerr != nil {
				e.logEvidenceError(ev.Decision.Transport, ev.RequestID, cerr)
				return errors.Join(primary, fmt.Errorf("finalize blocked evidence receipt: %w", cerr))
			}
			return primary
		}
	}
	return nil
}

func (e *Engine) finalizeBlockedEvidence(ctx context.Context, superseded receipt.Receipt, cause error) error {
	buildCtx := context.Background()
	if ctx != nil {
		buildCtx = context.WithoutCancel(ctx)
	}
	summary := "operation blocked: remote evidence delivery failed under fail_closed"
	if cause != nil {
		summary += ": " + redact.SanitizeLogString(cause.Error())
	}
	d := decision.Decision{
		Verdict:    decision.VerdictBlock,
		Allowed:    false,
		Layer:      "evidence",
		ReasonCode: blockreason.EvidenceFailure,
		Summary:    summary,
		Transport:  superseded.Transport,
		SessionID:  superseded.SessionID,
		PolicyHash: superseded.PolicyID,
		Metadata:   map[string]string{},
	}
	if superseded.AgentID != "" {
		d.SetMeta(decision.MetaAgentID, superseded.AgentID)
	}
	d.SetMeta(decision.MetaAction, superseded.RequestedOperation)
	if superseded.Target != "" {
		d.SetMeta(decision.MetaTarget, superseded.Target)
	}
	if superseded.ArgsDigest != "" {
		d.SetMeta(decision.MetaArgsDigest, superseded.ArgsDigest)
	}
	meta := &receipt.EvidenceMetadata{
		Version:               receipt.EvidenceMetadataVersion,
		Finalization:          receipt.FinalizationRemoteDeliveryFailure,
		SupersedesReceiptID:   superseded.ReceiptID,
		SupersedesReceiptHash: superseded.ReceiptHash,
		DeliveryPolicy:        remote.PolicyFailClosed,
	}
	finalRec, err := receipt.FromDecisionWithMetadata(buildCtx, d, superseded.ActionCategory, superseded.RequestedOperation, superseded.Target, receipt.OutcomeBlocked, "", e.Scanner, meta)
	if err != nil {
		return err
	}
	if _, err := e.Recorder.AppendReceipt(finalRec); err != nil {
		return err
	}
	if e.Telemetry != nil {
		e.Telemetry.RecordEvidence(string(finalRec.Verdict))
	}
	e.logEnforcedBlock("evidence_finalized_blocked", superseded.RequestedOperation, superseded.Target, d.Metadata, d)
	return nil
}

func (e *Engine) logEvidenceError(transport, reqID string, err error) {
	if e == nil || e.Audit == nil || err == nil {
		return
	}
	e.Audit.Log(audit.Event{
		Type:       "evidence_persist_error",
		Transport:  transport,
		Verdict:    decision.VerdictBlock,
		Layer:      "evidence",
		ReasonCode: blockreason.EvidenceFailure,
		RequestID:  reqID,
		Message:    redact.SanitizeLogString(err.Error()),
	})
}

// evidenceSummaryWithStreamMeta encodes streaming partial-forwarding and
// cancellation markers into the signed receipt Reason field. The receipt schema
// has no metadata map, so this preserves those markers across restart and
// offline verification without changing the signed schema or outcome vocabulary.
func evidenceSummaryWithStreamMeta(summary string, meta map[string]string) string {
	if len(meta) == 0 {
		return summary
	}
	var parts []string
	for _, key := range []string{"partial_forwarded", "stream_cancelled", "stream_timeout"} {
		if v, ok := meta[key]; ok && v != "" {
			parts = append(parts, key+"="+v)
		}
	}
	if len(parts) > 0 {
		suffix := "[watchman_stream: " + strings.Join(parts, " ") + "]"
		if strings.TrimSpace(summary) == "" {
			summary = suffix
		} else {
			summary = summary + " " + suffix
		}
	}
	if scope := meta["inspection_scope"]; scope != "" {
		inspection := "[watchman_inspection: scope=" + redact.SanitizeLogString(scope)
		if payload := meta["payload_inspection"]; payload != "" {
			inspection += " payload=" + redact.SanitizeLogString(payload)
		}
		inspection += "]"
		if strings.TrimSpace(summary) == "" {
			summary = inspection
		} else {
			summary = summary + " " + inspection
		}
	}
	return summary
}

func shouldRecordEvidence(eff config.EffectiveEvidencePolicy, ev decision.EvidenceInput) bool {
	if !eff.Enabled || eff.RecordingPolicy == config.EvidenceRecordingNone {
		return false
	}
	isLifecycle := strings.HasPrefix(ev.EventType, "killswitch_") ||
		strings.HasPrefix(ev.EventType, "containment_") ||
		strings.HasPrefix(ev.EventType, "approval_") ||
		strings.HasPrefix(ev.EventType, "policy_") ||
		strings.HasPrefix(ev.EventType, "subprocess_")
	switch eff.RecordingPolicy {
	case config.EvidenceRecordingBlocksOnly:
		return !ev.Decision.Allowed || isLifecycle
	case config.EvidenceRecordingSecurityEvents:
		return ev.Decision.Verdict != decision.VerdictAllow || isLifecycle
	default:
		return true
	}
}

func (e *Engine) logEnforcedBlock(evType, method, target string, meta map[string]string, d decision.Decision) {
	if e == nil || e.Audit == nil {
		return
	}
	e.Audit.LogDecision(evType, method, redact.SanitizeLogString(target), "", "", d)
	_ = meta
}

func inspectFindings(fs []finding.Finding) (immutable bool, maxSeverity string) {
	rank := func(sev string) int {
		switch strings.ToLower(sev) {
		case config.SeverityCritical:
			return 4
		case config.SeverityHigh:
			return 3
		case config.SeverityMedium:
			return 2
		case config.SeverityLow:
			return 1
		default:
			return 0
		}
	}
	bestRank := 0
	for _, f := range fs {
		if f.Immutable {
			immutable = true
		}
		if r := rank(f.Severity); r > bestRank {
			bestRank = r
			maxSeverity = f.Severity
		}
	}
	return immutable, maxSeverity
}

func findingFingerprint(d decision.Decision) string {
	if len(d.Findings) > 0 && d.Findings[0].ID != "" {
		return string(d.ReasonCode) + ":" + d.Findings[0].ID
	}
	if d.ReasonCode != "" {
		return d.Transport + ":" + string(d.ReasonCode)
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
