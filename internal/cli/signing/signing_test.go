// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

func TestSigningCmd_KeygenSignVerifyAndFingerprint(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	prefix := filepath.Join(dir, "testkey")

	var out bytes.Buffer
	cmdGen := Cmd()
	cmdGen.SetOut(&out)
	cmdGen.SetArgs([]string{"keygen", "--out", prefix, "--purpose", "rules-official-signing"})
	if err := cmdGen.Execute(); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	if !strings.Contains(out.String(), "sha256:") {
		t.Fatalf("expected fingerprint output, got:\n%s", out.String())
	}

	target := filepath.Join(dir, "bundle.yaml")
	if err := os.WriteFile(target, []byte("name: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmdSign := Cmd()
	cmdSign.SetOut(&bytes.Buffer{})
	cmdSign.SetArgs([]string{"sign", "--key", prefix + ".key.json", "--purpose", "rules-official-signing", target})
	if err := cmdSign.Execute(); err != nil {
		t.Fatalf("sign failed: %v", err)
	}

	out.Reset()
	cmdVerify := Cmd()
	cmdVerify.SetOut(&out)
	cmdVerify.SetArgs([]string{"verify", "--pub", prefix + ".pub", target})
	if err := cmdVerify.Execute(); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if !strings.Contains(out.String(), "Verified: OK") {
		t.Fatalf("unexpected verify output:\n%s", out.String())
	}

	// Tamper target file -> verify must fail with ExitSecurity.
	if err := os.WriteFile(target, []byte("name: tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdFail := Cmd()
	cmdFail.SetOut(&bytes.Buffer{})
	cmdFail.SetArgs([]string{"verify", "--pub", prefix + ".pub", target})
	if err := cmdFail.Execute(); err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitSecurity {
		t.Fatalf("expected ExitSecurity on tampered file, got err=%v code=%d", err, cliutil.ExitCodeOf(err))
	}

	out.Reset()
	cmdFP := Cmd()
	cmdFP.SetOut(&out)
	cmdFP.SetArgs([]string{"fingerprint", prefix + ".pub"})
	if err := cmdFP.Execute(); err != nil {
		t.Fatalf("fingerprint failed: %v", err)
	}
	if !strings.HasPrefix(out.String(), "sha256:") {
		t.Fatalf("unexpected fingerprint output: %q", out.String())
	}
}
