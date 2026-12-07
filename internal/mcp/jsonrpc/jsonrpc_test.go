// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"strings"
	"testing"
)

func TestValidateMessageSafetyChecks(t *testing.T) {
	t.Parallel()

	valid := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"a.txt"}}}`)
	if err := ValidateMessage(valid, DefaultMaxDepth); err != nil {
		t.Fatalf("expected valid message to pass, got %v", err)
	}

	badCases := []struct {
		name string
		raw  []byte
	}{
		{"duplicate key", []byte(`{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}`)},
		{"case-folded key", []byte(`{"jsonrpc":"2.0","id":1,"Method":"tools/call"}`)},
		{"case-folded params key", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"exec"}}`)},
		{"wrong version", []byte(`{"jsonrpc":"1.0","id":1,"method":"ping"}`)},
		{"invalid UTF-8", []byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\"}")},
		{"trailing token", []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"} {"extra":1}`)},
		{"deep nesting", []byte(strings.Repeat(`{"a":`, 200) + `1` + strings.Repeat(`}`, 200))},
	}

	for _, tc := range badCases {
		if err := ValidateMessage(tc.raw, DefaultMaxDepth); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
}
