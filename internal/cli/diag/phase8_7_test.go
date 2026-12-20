// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestCheckCommandRedactsURLCredentialsAndQuerySecrets(t *testing.T) {
	cmd := CheckCmd()
	var out, errBuf bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"--url", "https://alice:supersecret@example.com/hook?api_key=tok_12345"})
	err := cmd.Execute()
	if !errors.Is(err, ErrURLBlocked) {
		t.Fatalf("expected ErrURLBlocked for URL with embedded credentials, got %v (stderr=%s)", err, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, "Scanning URL:") {
		t.Fatalf("expected Scanning URL output, got: %s", got)
	}
	if strings.Contains(got, "supersecret") || strings.Contains(got, "tok_12345") {
		t.Fatalf("diagnostic output leaked credentials/query secret: %s", got)
	}
}
