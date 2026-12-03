// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	domrules "github.com/Sourojitbanerjee/WatchmanAI/internal/rules"
	domsign "github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

func TestRulesCmd_InstallVerifyStatusListRemoveAndSchema(t *testing.T) {
	t.Parallel()

	pub, priv, err := domsign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	fp := domrules.KeyFingerprint(pub)
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)

	workDir := t.TempDir()
	rulesDir := filepath.Join(workDir, "rules")
	stageDir := filepath.Join(workDir, "src")
	if err := os.MkdirAll(stageDir, 0o750); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(workDir, "watchman.yaml")
	cfgYAML := "version: 1\nrules:\n  rules_dir: " + rulesDir + "\n  trust_embedded_keys: false\n  allow_unversioned_bundle_load: true\n  trusted_keys:\n    - name: partner\n      public_key: " + fp + "\n      tier: community\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	bundleYAML := `format_version: 2
name: partner-secrets
version: "2026.12.1"
author: "Watchman Test"
description: "Signed community secrets pack"
min_watchman: "0.0.0"
tier: community
monotonic_version: 2
published_at: "2026-12-01T00:00:00Z"
expires_at: "` + future + `"
required_features:
  - dlp
key_id: "` + fp + `"
rules:
  - id: partner-tok-001
    type: dlp
    status: stable
    name: Partner Secret Token
    description: Detects pt_ secrets
    severity: critical
    confidence: high
    pattern:
      regex: 'pt_[A-Za-z0-9]{16}'
`
	bundleFile := filepath.Join(stageDir, "bundle.yaml")
	if err := os.WriteFile(bundleFile, []byte(bundleYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	sig, err := domsign.SignBytes([]byte(bundleYAML), priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := domsign.SaveSignature(sig, bundleFile+domsign.SigExtension); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	cmdInstall := Cmd()
	cmdInstall.SetOut(&out)
	cmdInstall.SetErr(&bytes.Buffer{})
	cmdInstall.SetArgs([]string{"install", "--config", cfgPath, stageDir})
	if err := cmdInstall.Execute(); err != nil {
		t.Fatalf("rules install failed: %v", err)
	}
	if !strings.Contains(out.String(), "Installed bundle partner-secrets") {
		t.Fatalf("unexpected install output:\n%s", out.String())
	}

	// Verify installed bundle.
	out.Reset()
	cmdVerify := Cmd()
	cmdVerify.SetOut(&out)
	cmdVerify.SetErr(&bytes.Buffer{})
	cmdVerify.SetArgs([]string{"verify", "--config", cfgPath})
	if err := cmdVerify.Execute(); err != nil {
		t.Fatalf("rules verify failed: %v", err)
	}
	if !strings.Contains(out.String(), "partner-secrets: OK") {
		t.Fatalf("unexpected verify output:\n%s", out.String())
	}

	// Rollback install to monotonic_version: 1 must fail closed!
	rollbackYAML := strings.Replace(bundleYAML, "monotonic_version: 2", "monotonic_version: 1", 1)
	if err := os.WriteFile(bundleFile, []byte(rollbackYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	rbSig, err := domsign.SignBytes([]byte(rollbackYAML), priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := domsign.SaveSignature(rbSig, bundleFile+domsign.SigExtension); err != nil {
		t.Fatal(err)
	}
	cmdRollback := Cmd()
	cmdRollback.SetOut(&bytes.Buffer{})
	cmdRollback.SetErr(&bytes.Buffer{})
	cmdRollback.SetArgs([]string{"install", "--config", cfgPath, stageDir})
	if err := cmdRollback.Execute(); err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitSecurity {
		t.Fatalf("expected ExitSecurity on version rollback, got err=%v code=%d", err, cliutil.ExitCodeOf(err))
	}

	// List, Status, Schema, and Remove.
	out.Reset()
	cmdStatus := Cmd()
	cmdStatus.SetOut(&out)
	cmdStatus.SetErr(&bytes.Buffer{})
	cmdStatus.SetArgs([]string{"status", "--config", cfgPath, "--json"})
	if err := cmdStatus.Execute(); err != nil {
		t.Fatalf("rules status failed: %v", err)
	}
	var sr map[string]any
	if jsonErr := json.Unmarshal(out.Bytes(), &sr); jsonErr != nil {
		t.Fatal(jsonErr)
	}

	out.Reset()
	cmdSchema := Cmd()
	cmdSchema.SetOut(&out)
	cmdSchema.SetArgs([]string{"schema", "--allow-dev"})
	if err := cmdSchema.Execute(); err != nil {
		t.Fatalf("rules schema failed: %v", err)
	}
	if !strings.Contains(out.String(), `"name": "watchman"`) {
		t.Fatalf("expected watchman schema producer, got:\n%s", out.String())
	}

	cmdRemove := Cmd()
	cmdRemove.SetOut(&bytes.Buffer{})
	cmdRemove.SetErr(&bytes.Buffer{})
	cmdRemove.SetArgs([]string{"remove", "--config", cfgPath, "partner-secrets"})
	if err := cmdRemove.Execute(); err != nil {
		t.Fatalf("rules remove failed: %v", err)
	}
}
