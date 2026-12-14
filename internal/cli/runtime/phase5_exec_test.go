// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func TestPhase5ExecRecordsOutcomeReceiptsAndVerifiesOffline(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	evDir := filepath.Join(tmp, "evidence")
	privPath := filepath.Join(tmp, "receipt.key")
	pubPath := filepath.Join(tmp, "receipt.pub")
	cfgPath := filepath.Join(tmp, "watchman.yaml")
	sentinelPath := filepath.Join(tmp, "killswitch.sentinel")

	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := signing.SavePrivateKeyJSON(priv, signing.PurposeReceiptSigning, privPath); err != nil {
		t.Fatalf("SavePrivateKeyJSON: %v", err)
	}
	if err := signing.SavePublicKeyHexFromPrivateKey(priv, pubPath, 0o600); err != nil {
		t.Fatalf("SavePublicKeyHexFromPrivateKey: %v", err)
	}

	cfgYAML := "version: 1\nmode: balanced\ndlp:\n  scan_env: false\nkill_switch:\n  enabled: false\n  sentinel_file: " + sentinelPath + "\nevidence:\n  enabled: true\n  storage_path: " + evDir + "\n  signing_key_path: " + privPath + "\n  public_key_path: " + pubPath + "\n  recording_policy: all\n  fail_policy: fail_closed\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// 1. Successful command execution -> subprocess_policy(allowed) + subprocess_execution(executed).
	runExec := func(extraArgs ...string) error {
		cmd := ExecCmd()
		var out, errBuf bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		cmd.SetArgs(append([]string{"-c", cfgPath, "--agent", "exec-agent", "--session", "sess-exec-1"}, extraArgs...))
		return cmd.Execute()
	}

	if err := runExec("--", "/bin/sh", "-c", "echo ok"); err != nil {
		t.Fatalf("ExecCmd echo ok failed: %v", err)
	}

	// 2. Failing subprocess exit -> subprocess_policy(allowed) + subprocess_execution(execution_failed).
	if err := runExec("--", "/bin/sh", "-c", "exit 7"); err == nil {
		t.Fatalf("expected non-zero subprocess exit error")
	}

	// 3. Kill-switch active at launch -> subprocess_policy(kill_switched) without running command.
	if err := os.WriteFile(sentinelPath, []byte("emergency\n"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	markerPath := filepath.Join(tmp, "should_not_exist")
	if err := runExec("--", "/bin/sh", "-c", "touch "+markerPath); err == nil {
		t.Fatalf("expected kill-switched exec to fail")
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("command executed despite active kill switch sentinel")
	}

	ver, err := evidence.VerifyPath(evDir, evidence.VerifyOptions{
		TrustedPublicKeys: []ed25519.PublicKey{pub},
		RequireSignature:  true,
		StrictPermissions: true,
	})
	if err != nil {
		t.Fatalf("VerifyPath: %v", err)
	}
	if ver.Status != evidence.StatusValid || !ver.ChainIntact || !ver.AuthenticityVerified {
		t.Fatalf("expected VALID evidence, got %+v", ver)
	}
	if ver.TotalEvents != 5 {
		t.Fatalf("expected 5 subprocess evidence events, got %d (%+v)", ver.TotalEvents, ver.Events)
	}

	var sawAllowed, sawExecuted, sawFailed, sawKillSwitched bool
	for _, ev := range ver.Events {
		r := ev.Receipt
		switch r.Outcome {
		case receipt.OutcomeAllowed:
			sawAllowed = true
		case receipt.OutcomeExecuted:
			sawExecuted = true
		case receipt.OutcomeExecutionFailed:
			sawFailed = true
		case receipt.OutcomeKillSwitched:
			if r.Verdict == decision.VerdictKillSwitch {
				sawKillSwitched = true
			}
		}
		if r.ActionCategory != receipt.CategoryProcessExec {
			t.Fatalf("expected category=%s, got %s", receipt.CategoryProcessExec, r.ActionCategory)
		}
	}
	if !sawAllowed || !sawExecuted || !sawFailed || !sawKillSwitched {
		t.Fatalf("missing expected exec lifecycle outcomes: allowed=%v executed=%v failed=%v ks=%v", sawAllowed, sawExecuted, sawFailed, sawKillSwitched)
	}

	// Verify ExecCmd rejects invalid --evidence-fail-policy flag cleanly.
	err = runExec("--evidence-fail-policy", "ignore", "--", "/bin/sh", "-c", "echo bad")
	if err == nil || !strings.Contains(err.Error(), "fail_policy") {
		t.Fatalf("expected invalid fail_policy config error, got %v", err)
	}
}
