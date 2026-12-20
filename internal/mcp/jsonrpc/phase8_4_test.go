// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"strings"
	"testing"
)

func TestValidateMessageRejectsParserDiscrepancies(t *testing.T) {
	t.Parallel()
	bad := []string{
		`{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"} trailing`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"x\":\"\xff\"}}",
		`{"jsonrpc":"2.0","id":{"nested":1},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":[1],"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1,"x":2}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","NAME":"b"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"k":1,"k":2}}}`,
	}
	for _, raw := range bad {
		if err := ValidateMessage([]byte(raw), DefaultMaxDepth); err == nil {
			t.Fatalf("malformed message accepted: %s", raw)
		}
	}
	good := []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"name":"read","arguments":{"path":"a"}}}`,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]`,
	}
	for _, raw := range good {
		if err := ValidateMessage([]byte(raw), DefaultMaxDepth); err != nil {
			t.Fatalf("valid message rejected: %v (%s)", err, raw)
		}
		msgs, _, err := ParseMessages([]byte(raw))
		if err != nil || len(msgs) == 0 {
			t.Fatalf("ParseMessages failed: err=%v msgs=%d", err, len(msgs))
		}
	}
}

func TestExtractFieldsRejectsTrailingTokensAndInvalidUTF8(t *testing.T) {
	t.Parallel()
	if _, err := ExtractFields([]byte(`{"a":1}{"b":2}`), DefaultMaxDepth, DefaultMaxNodes); err == nil {
		t.Fatal("expected trailing tokens rejection")
	}
	if _, err := ExtractFields([]byte("{\"a\":\"\xff\"}"), DefaultMaxDepth, DefaultMaxNodes); err == nil {
		t.Fatal("expected invalid UTF-8 rejection")
	}
}

func FuzzValidateAndParseJSONRPC(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`))
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"x\"}}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			data = data[:8192]
		}
		if err := ValidateMessage(data, DefaultMaxDepth); err != nil {
			return
		}
		msgs, _, err := ParseMessages(data)
		if err != nil && strings.TrimSpace(string(data)) != "" {
			// ParseMessages re-validates duplicate keys; any disagreement with
			// ValidateMessage on accepted input is a parser discrepancy.
			t.Fatalf("ValidateMessage accepted but ParseMessages failed: %v", err)
		}
		_ = msgs
	})
}
