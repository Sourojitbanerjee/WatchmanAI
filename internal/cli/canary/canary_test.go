// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package canary

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCanaryCmd_YAMLAndJSON(t *testing.T) {
	t.Parallel()

	var out, errBuf bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "${AWS_CANARY_KEY}") || errBuf.Len() != 0 {
		t.Fatalf("unexpected default output: out=%q err=%q", out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	cmdJSON := Cmd()
	cmdJSON.SetOut(&out)
	cmdJSON.SetErr(&errBuf)
	cmdJSON.SetArgs([]string{"--format", "json", "--literal", "--value", "canary-decoy-123"})
	if err := cmdJSON.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errBuf.String(), "--literal") {
		t.Fatalf("expected stderr warning with --literal, got %q", errBuf.String())
	}
	var decoded map[string]jsonCanaryTokens
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded["canary_tokens"].Tokens) != 1 || decoded["canary_tokens"].Tokens[0].Value != "canary-decoy-123" {
		t.Fatalf("unexpected JSON payload: %+v", decoded)
	}
}
