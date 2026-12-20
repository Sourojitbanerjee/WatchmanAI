// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package jsonscan

import (
	"bytes"
	"testing"
)

func TestRejectDuplicateKeysFailsClosedOnMalformedJSON(t *testing.T) {
	t.Parallel()
	for _, bad := range [][]byte{
		[]byte(`{"a":1`),
		[]byte(`not json`),
		[]byte(`{"a":1}{"b":2}`),
		[]byte("{\"a\":\"\xff\"}"),
		[]byte(``),
	} {
		if err := RejectDuplicateKeys(bad); err == nil {
			t.Fatalf("malformed JSON accepted by RejectDuplicateKeys: %q", bad)
		}
	}
	if err := RejectDuplicateKeys([]byte(`{"a":1,"b":[{"c":2}]}`)); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	if err := RejectDuplicateKeys([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestRejectCaseFoldedAliasesRejectsInvalidUTF8(t *testing.T) {
	t.Parallel()
	if err := RejectCaseFoldedAliases([]byte("{\"\xff\":1}"), "jsonrpc"); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}

func FuzzRejectDuplicateKeys(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":[1,2]}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Add([]byte(`{"a":`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			data = data[:8192]
		}
		_ = RejectDuplicateKeys(data)
		_ = RejectCaseFoldedAliases(bytes.TrimSpace(data), "jsonrpc", "id", "method")
	})
}
