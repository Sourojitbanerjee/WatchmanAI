// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package chains

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestHashedTaintFlowIsolationAndExpiration(t *testing.T) {
	t.Parallel()

	m := New(config.ToolChainDetection{
		Enabled:         true,
		Action:          config.ActionBlock,
		MaxGap:          3,
		TaintTTLSeconds: 1,
	})
	secret := "Ab3xY9zAb3xY9zAb3xY9zAb3xY9zQ7w"
	m.RecordOutput("sess-A", `{"content":[{"type":"text","text":"token=`+secret+`"}]}`)

	// Reading the value is allowed; sending it to a network sink is tainted.
	if v := m.CheckTaint("sess-A", "read_file", `{"path":"notes.txt","data":"`+secret+`"}`); v.Matched {
		t.Fatalf("read tool must not trigger taint exfiltration: %+v", v)
	}
	v := m.CheckTaint("sess-A", "upload_file", `{"data":"`+secret+`"}`)
	if !v.Matched || v.PatternName != "tainted-output-exfiltration" || v.Action != config.ActionBlock {
		t.Fatalf("expected tainted output exfiltration, got %+v", v)
	}
	if v := m.CheckTaint("sess-B", "upload_file", `{"data":"`+secret+`"}`); v.Matched {
		t.Fatal("taint must never cross sessions")
	}

	time.Sleep(1100 * time.Millisecond)
	if v := m.CheckTaint("sess-A", "upload_file", `{"data":"`+secret+`"}`); v.Matched {
		t.Fatal("taint must expire after configured TTL")
	}
}

func taintTok(n int) string {
	if n <= 2 {
		return strings.Repeat("A", n)
	}
	return "A1" + strings.Repeat("x", n-2)
}

func TestTaintCandidateLengthBoundaries(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		n    int
		want bool
	}{
		{15, false},
		{16, true},
		{512, true},
		{513, false},
	} {
		tok := taintTok(tc.n)
		if got := isTaintCandidate(tok); got != tc.want {
			t.Fatalf("isTaintCandidate(len=%d)=%v want %v", tc.n, got, tc.want)
		}
		tokens := taintCandidateTokens("value=" + tok + " end")
		if tc.want && (len(tokens) != 1 || tokens[0] != tok) {
			t.Fatalf("expected single token for len=%d, got %d", tc.n, len(tokens))
		}
		if !tc.want && len(tokens) != 0 {
			t.Fatalf("expected no token for len=%d, got %d", tc.n, len(tokens))
		}
	}

	m := New(config.ToolChainDetection{Enabled: true, Action: config.ActionBlock, MaxGap: 3})
	maxTok := taintTok(512)
	m.RecordOutput("sess-max", `{"text":"`+maxTok+`"}`)
	if v := m.CheckTaint("sess-max", "upload_file", `{"data":"`+maxTok+`"}`); !v.Matched {
		t.Fatal("512-byte token must be tracked and matched")
	}

	overTok := taintTok(513)
	m.RecordOutput("sess-over", `{"text":"`+overTok+`"}`)
	if v := m.CheckTaint("sess-over", "upload_file", `{"data":"`+overTok+`"}`); v.Matched {
		t.Fatal("513-byte token must not be tracked")
	}

	shortTok := taintTok(15)
	m.RecordOutput("sess-short", `{"text":"`+shortTok+`"}`)
	if v := m.CheckTaint("sess-short", "upload_file", `{"data":"`+shortTok+`"}`); v.Matched {
		t.Fatal("15-byte token must not be tracked")
	}

	// Oversized input must not bypass the per-output token cap.
	var many strings.Builder
	for i := 0; i < maxTaintTokensScan+20; i++ {
		// Unique 16-byte tokens with a hex prefix.
		many.WriteString("tok")
		many.WriteString(base64.RawURLEncoding.EncodeToString([]byte{byte(i >> 8), byte(i)}))
		many.WriteString("A1x9x9x9x9=")
		many.WriteString(",")
	}
	if got := len(taintCandidateTokens(many.String())); got != maxTaintTokensScan {
		t.Fatalf("expected token scan cap %d, got %d", maxTaintTokensScan, got)
	}
}

func TestTaintTokenizerUnicodeMalformedAndBinary(t *testing.T) {
	t.Parallel()

	secret := "Ab3xY9zAb3xY9zQ7w"
	cases := []struct {
		name string
		text string
	}{
		{"unicode_prefix", "caf\u00e9 " + secret},
		{"unicode_separator", "\u00a0" + secret + "\u2003tail"},
		{"malformed_utf8", string([]byte{0xff, 0xfe, ' '}) + secret},
		{"binary_controls", "\x00\x01" + secret + "\x7f\x02"},
		{"duplicate_same_token", secret + "=" + secret},
	}
	for _, tc := range cases {
		if testing.Short() && tc.name == "" {
			continue
		}
		tokens := taintCandidateTokens(tc.text)
		if tc.name == "duplicate_same_token" {
			if len(tokens) != 1 || tokens[0] != secret {
				t.Fatalf("%s: expected deduplicated token, got %v", tc.name, tokens)
			}
			continue
		}
		found := false
		for _, tok := range tokens {
			if tok == secret {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: expected secret token, got %v", tc.name, tokens)
		}
	}

	// Unicode inside a candidate invalidates that token (non-ASCII bytes are
	// rejected) but must never panic or corrupt adjacent delimited tokens.
	if tokens := taintCandidateTokens("caf\u00e9" + secret); len(tokens) != 0 {
		t.Fatalf("unicode-prefixed token must be rejected, got %v", tokens)
	}
	if tokens := taintCandidateTokens(strings.Repeat("A1", 200000)); len(tokens) != 0 {
		t.Fatalf("oversized token must be rejected, got %d tokens", len(tokens))
	}
	binary := make([]byte, 4096)
	for i := range binary {
		binary[i] = byte(i)
	}
	_ = taintCandidateTokens(string(binary))

	m := New(config.ToolChainDetection{Enabled: true, Action: config.ActionBlock, MaxGap: 3})
	m.RecordOutput("sess-unicode", "token=\u00a0"+secret+"\x00")
	if v := m.CheckTaint("sess-unicode", "upload_file", `{"data":"`+secret+`"}`); !v.Matched {
		t.Fatal("token delimited by Unicode whitespace/control must be tracked and matched")
	}
}
