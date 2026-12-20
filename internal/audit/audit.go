// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package audit provides structured secret-safe JSON/text audit logging for
// Watchman runtime boundaries (MCP, HTTP, CONNECT, WebSocket, and A2A).
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

// Direction constants used in WebSocket / proxy / MCP audit events.
const (
	DirectionClientToServer = "client_to_server"
	DirectionServerToClient = "server_to_client"
)

// Event represents one structured runtime audit entry. All string fields are
// sanitized before writing and target URLs have credentials stripped.
type Event struct {
	Timestamp     string             `json:"timestamp"`
	Type          string             `json:"event"`
	Transport     string             `json:"transport,omitempty"`
	Direction     string             `json:"direction,omitempty"`
	Verdict       decision.Verdict   `json:"verdict,omitempty"`
	Layer         string             `json:"layer,omitempty"`
	ReasonCode    blockreason.Reason `json:"reason_code,omitempty"`
	Method        string             `json:"method,omitempty"`
	Target        string             `json:"target,omitempty"`
	ToolName      string             `json:"tool_name,omitempty"`
	SessionID     string             `json:"session_id,omitempty"`
	AgentID       string             `json:"agent_id,omitempty"`
	ApprovalID    string             `json:"approval_id,omitempty"`
	RequestID     string             `json:"request_id,omitempty"`
	ClientIP      string             `json:"client_ip,omitempty"`
	Status        int                `json:"status,omitempty"`
	Bytes         int64              `json:"bytes,omitempty"`
	DurationMS    int64              `json:"duration_ms,omitempty"`
	RuleID        string             `json:"rule_id,omitempty"`
	Severity      string             `json:"severity,omitempty"`
	Evidence      string             `json:"evidence,omitempty"`
	Message       string             `json:"message,omitempty"`
	FindingsCount int                `json:"findings_count,omitempty"`
}

// Logger emits structured JSON or key-value text audit logs thread-safely.
type Logger struct {
	mu             sync.Mutex
	w              io.Writer
	file           *os.File
	format         string // "json" | "text"
	includeAllowed bool
	includeBlocked bool
	minLevel       int
	now            func() time.Time
}

// Options configures a runtime audit Logger.
type Options struct {
	Format         string // "json" (default) or "text"
	Output         string // "stdout", "stderr", "file", "both"
	FilePath       string
	IncludeAllowed bool
	IncludeBlocked bool
	// Level filters events below the configured severity (debug, info, warn, error).
	Level  string
	Stream io.Writer // optional explicit writer for tests/custom streams
}

func auditLevelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return 10
	case "warn", "warning":
		return 30
	case "error":
		return 40
	default:
		return 20
	}
}

func eventLevelRank(ev Event) int {
	switch ev.Verdict {
	case decision.VerdictKillSwitch:
		return 40
	case decision.VerdictBlock, decision.VerdictContain, decision.VerdictRequireApproval:
		return 30
	}
	if strings.Contains(ev.Type, "error") || strings.Contains(ev.Type, "failure") {
		return 30
	}
	return 20
}

// New constructs an audit Logger from Options.
func New(opts Options) (*Logger, error) {
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "text" {
		return nil, fmt.Errorf("invalid audit format %q", opts.Format)
	}

	var writers []io.Writer
	var openedFile *os.File

	if opts.Stream != nil {
		writers = append(writers, opts.Stream)
	} else {
		switch strings.ToLower(strings.TrimSpace(opts.Output)) {
		case "", "stdout":
			writers = append(writers, os.Stdout)
		case "stderr":
			writers = append(writers, os.Stderr)
		case "file", "both":
			if strings.TrimSpace(opts.FilePath) == "" {
				return nil, fmt.Errorf("audit log file path required when output is %q", opts.Output)
			}
			clean := filepath.Clean(opts.FilePath)
			f, err := openAuditLogFile(clean)
			if err != nil {
				return nil, fmt.Errorf("open audit log file: %w", err)
			}
			openedFile = f
			if strings.EqualFold(opts.Output, "both") {
				writers = append(writers, os.Stdout, f)
			} else {
				writers = append(writers, f)
			}
		default:
			return nil, fmt.Errorf("invalid audit output %q", opts.Output)
		}
	}

	var w io.Writer
	if len(writers) == 1 {
		w = writers[0]
	} else {
		w = io.MultiWriter(writers...)
	}

	return &Logger{
		w:              w,
		file:           openedFile,
		format:         format,
		includeAllowed: opts.IncludeAllowed,
		includeBlocked: opts.IncludeBlocked,
		minLevel:       auditLevelRank(opts.Level),
		now:            time.Now,
	}, nil
}

// Close closes any underlying file handle opened by New.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

// Log writes a sanitized event to the configured output respecting include flags.
func (l *Logger) Log(ev Event) {
	if l == nil {
		return
	}
	isControlLifecycle := strings.HasPrefix(ev.Type, "killswitch_") || strings.HasPrefix(ev.Type, "containment_") || strings.HasPrefix(ev.Type, "approval_") || strings.HasPrefix(ev.Type, "policy_")
	if l.minLevel > 0 && eventLevelRank(ev) < l.minLevel {
		return
	}
	if ev.Verdict == decision.VerdictAllow && !l.includeAllowed && !isControlLifecycle {
		return
	}
	if (ev.Verdict == decision.VerdictBlock || ev.Verdict == decision.VerdictRequireApproval ||
		ev.Verdict == decision.VerdictContain || ev.Verdict == decision.VerdictKillSwitch) &&
		!l.includeBlocked && !isControlLifecycle {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = l.now().UTC().Format(time.RFC3339Nano)
	}
	ev = sanitizeEvent(ev)

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w == nil {
		return
	}
	if l.format == "text" {
		_, _ = fmt.Fprintf(l.w, "%s event=%s transport=%s verdict=%s layer=%s reason=%s target=%q msg=%q\n",
			ev.Timestamp, ev.Type, ev.Transport, ev.Verdict, ev.Layer, ev.ReasonCode, ev.Target, ev.Message)
		return
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = l.w.Write(append(data, '\n'))
}

// LogDecision logs a unified Decision at the specified runtime boundary.
func (l *Logger) LogDecision(eventType, method, target, toolName, requestID string, d decision.Decision) {
	if l == nil {
		return
	}
	var ruleID, severity, evidence string
	if len(d.Findings) > 0 {
		ruleID = d.Findings[0].RuleID
		severity = d.Findings[0].Severity
		evidence = d.Findings[0].RedactedEvidence
	}
	l.Log(Event{
		Type:          eventType,
		Transport:     d.Transport,
		Verdict:       d.Verdict,
		Layer:         d.Layer,
		ReasonCode:    d.ReasonCode,
		Method:        method,
		Target:        target,
		ToolName:      toolName,
		SessionID:     d.SessionID,
		AgentID:       d.Metadata[decision.MetaAgentID],
		ApprovalID:    d.Metadata[decision.MetaApprovalID],
		RequestID:     requestID,
		RuleID:        ruleID,
		Severity:      severity,
		Evidence:      evidence,
		Message:       d.Summary,
		FindingsCount: len(d.Findings),
	})
}

func sanitizeEvent(ev Event) Event {
	ev.Type = redact.SanitizeLogString(ev.Type)
	ev.Transport = redact.SanitizeLogString(ev.Transport)
	ev.Direction = redact.SanitizeLogString(ev.Direction)
	ev.Layer = redact.SanitizeLogString(ev.Layer)
	ev.Method = redact.SanitizeLogString(ev.Method)
	if ev.Target != "" && strings.Contains(ev.Target, "://") {
		ev.Target = redact.URL(ev.Target)
	} else {
		ev.Target = redact.SanitizeLogString(ev.Target)
	}
	ev.ToolName = redact.SanitizeLogString(ev.ToolName)
	ev.SessionID = maskSessionID(ev.SessionID)
	ev.AgentID = redact.SanitizeLogString(ev.AgentID)
	ev.ApprovalID = redact.SanitizeLogString(ev.ApprovalID)
	ev.RequestID = redact.SanitizeLogString(ev.RequestID)
	ev.ClientIP = redact.SanitizeLogString(ev.ClientIP)
	ev.RuleID = redact.SanitizeLogString(ev.RuleID)
	ev.Severity = redact.SanitizeLogString(ev.Severity)
	ev.Evidence = redact.SanitizeLogString(ev.Evidence)
	ev.Message = redact.SanitizeLogString(ev.Message)
	return ev
}

// maskSessionID preserves only an opaque prefix so logs can correlate sessions
// without leaking live bearer/session tokens.
func maskSessionID(id string) string {
	id = redact.SanitizeLogString(strings.TrimSpace(id))
	if id == "" {
		return ""
	}
	if len(id) <= 10 {
		return "sess:[REDACTED]"
	}
	return id[:8] + "..."
}

func openAuditLogFile(clean string) (*os.File, error) {
	if linfo, err := os.Lstat(clean); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, fmt.Errorf("audit log path %q must be a regular non-symlink file", clean)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if dir := filepath.Dir(clean); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("audit log path %q must be a regular file", clean)
	}
	if linfo, err := os.Lstat(clean); err == nil && !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, fmt.Errorf("audit log path %q changed during open", clean)
	}
	return f, nil
}
