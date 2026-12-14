// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

var (
	authHeaderValueRe = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*).*$`)
	authSchemeValueRe = regexp.MustCompile(`(?i)\b(bearer|basic|splunk)\s+[A-Za-z0-9\-._~+/=]+`)
	urlUserinfoRe     = regexp.MustCompile(`(?i)(://)[^/\s@]+@`)
)

// scrubCredentials removes header-style credential values that the generic log
// scrubber can leave behind.
func scrubCredentials(s string) string {
	if s == "" {
		return s
	}
	s = authHeaderValueRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = urlUserinfoRe.ReplaceAllString(s, "${1}[REDACTED]@")
	return authSchemeValueRe.ReplaceAllString(s, "${1} [REDACTED]")
}

// Event categories.
const (
	CategoryDecision    = "decision"
	CategoryEvidence    = "evidence"
	CategoryApproval    = "approval"
	CategoryContainment = "containment"
	CategoryKillSwitch  = "killswitch"
	CategoryDelivery    = "delivery"
	CategorySystem      = "system"
)

// Levels, ordered from most to least verbose.
const (
	LevelDebug = "debug"
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

// LevelRank returns a numeric rank for filtering; unknown levels rank as info.
func LevelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case LevelDebug:
		return 10
	case LevelInfo, "":
		return 20
	case LevelWarn:
		return 30
	case LevelError:
		return 40
	default:
		return 20
	}
}

// Event is Watchman's common, redaction-safe structured telemetry record.
type Event struct {
	Timestamp     string            `json:"timestamp"`
	Category      string            `json:"category"`
	Level         string            `json:"level"`
	Event         string            `json:"event"`
	Transport     string            `json:"transport,omitempty"`
	Verdict       string            `json:"verdict,omitempty"`
	Layer         string            `json:"layer,omitempty"`
	ReasonCode    string            `json:"reason_code,omitempty"`
	RequestID     string            `json:"request_id,omitempty"`
	CorrelationID string            `json:"correlation_id,omitempty"`
	AgentRef      string            `json:"agent_ref,omitempty"`
	SessionRef    string            `json:"session_ref,omitempty"`
	Target        string            `json:"target,omitempty"`
	Message       string            `json:"message,omitempty"`
	FindingsCount int               `json:"findings_count,omitempty"`
	Extra         map[string]string `json:"extra,omitempty"`
}

// HashRef derives a stable, non-reversible reference for an agent or session.
func HashRef(prefix, value string) string {
	v := strings.TrimSpace(value)
	if v == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(prefix + "\x00" + v))
	return prefix + "_" + hex.EncodeToString(sum[:8])
}

// Sanitize applies Watchman's redaction rules and replaces agent/session IDs
// with stable references. It never includes raw credentials or user identities.
func (e Event) Sanitize() Event {
	clean := func(v string) string { return redact.SanitizeLogString(scrubCredentials(v)) }
	e.Category = clean(e.Category)
	e.Event = clean(e.Event)
	e.Transport = clean(e.Transport)
	e.Verdict = clean(e.Verdict)
	e.Layer = clean(e.Layer)
	e.ReasonCode = clean(e.ReasonCode)
	e.RequestID = clean(e.RequestID)
	e.CorrelationID = clean(e.CorrelationID)
	e.AgentRef = clean(e.AgentRef)
	e.SessionRef = clean(e.SessionRef)
	e.Target = clean(e.Target)
	e.Message = clean(e.Message)
	if len(e.Extra) > 0 {
		out := make(map[string]string, len(e.Extra))
		for k, v := range e.Extra {
			out[clean(k)] = clean(v)
		}
		e.Extra = out
	}
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if e.Level == "" {
		e.Level = LevelInfo
	}
	return e
}

// ID returns a stable deduplication key for the event.
func (e Event) ID() string {
	sum := sha256.Sum256([]byte(e.Category + "\x00" + e.Event + "\x00" + e.Timestamp + "\x00" + e.Message + "\x00" + e.Target))
	return hex.EncodeToString(sum[:16])
}

// MarshalJSON keeps HTML escaping off for predictable SIEM ingestion.
func (e Event) MarshalJSON() ([]byte, error) {
	type alias Event
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(alias(e)); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}
