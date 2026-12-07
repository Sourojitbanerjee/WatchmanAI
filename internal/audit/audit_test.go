// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
)

func TestAuditLoggerRedactsCredentialsAndControlChars(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	l, err := New(Options{
		Format:         "json",
		Stream:         &buf,
		IncludeAllowed: false,
		IncludeBlocked: true,
	})
	if err != nil {
		t.Fatalf("New audit logger: %v", err)
	}

	// Allowed event suppressed when IncludeAllowed=false.
	l.LogDecision("mcp_call", "tools/call", "https://api.example.com", "read_file", "req-1", decision.Allow("mcp_stdio", "mcp"))
	if buf.Len() != 0 {
		t.Fatalf("expected allow event skipped, got %q", buf.String())
	}

	d := decision.Block("fetch", "dlp", blockreason.DLPMatch, "secret\r\nauthorization: sk-ant-api03-1234567890abcdef", finding.Finding{
		RuleID:           "anthropic-api-key",
		Severity:         "critical",
		RedactedEvidence: "sk-a...[REDACTED]",
	})
	d.SessionID = "raw-bearer-session-token-1234567890"
	l.LogDecision("http_request", "GET", "https://user:rawpass@evil.example/cb?token=secret999&ok=1", "", "req-2", d)

	raw := buf.String()
	for _, forbidden := range []string{"rawpass", "secret999", "raw-bearer-session-token-1234567890", "sk-ant-api03-1234567890abcdef"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("audit log leaked sensitive value %q: %s", forbidden, raw)
		}
	}
	var parsed Event
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &parsed); err != nil {
		t.Fatalf("unmarshal audit JSON: %v", err)
	}
	if parsed.Verdict != decision.VerdictBlock || parsed.ReasonCode != blockreason.DLPMatch {
		t.Fatalf("unexpected parsed audit event: %+v", parsed)
	}
}
