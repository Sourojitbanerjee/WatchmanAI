// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

func TestCheckCommandModesAndFlags(t *testing.T) {
	t.Parallel()

	t.Run("default config check", func(t *testing.T) {
		var out bytes.Buffer
		cmd := CheckCmd()
		cmd.SetOut(&out)
		cmd.SetArgs(nil)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("default check failed: %v", err)
		}
		if !strings.Contains(out.String(), "using built-in defaults") {
			t.Fatalf("expected default notice, got:\n%s", out.String())
		}
	})

	t.Run("json output and warnings", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "audit.yaml")
		if err := os.WriteFile(cfgPath, []byte("version: 1\nmode: audit\n"), 0o600); err != nil {
			t.Fatalf("write audit yaml: %v", err)
		}

		var out bytes.Buffer
		cmd := CheckCmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"--config", cfgPath, "--json"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("json check failed: %v", err)
		}
		var rep checkReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal check json: %v", err)
		}
		if !rep.Valid || rep.Mode != "audit" || !rep.Enforce || len(rep.Warnings) == 0 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("runtime credential resolution flag", func(t *testing.T) {
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "token")
		if err := os.WriteFile(tokenPath, []byte("tok-123\n"), 0o600); err != nil {
			t.Fatalf("write token: %v", err)
		}
		cfgPath := filepath.Join(dir, "watchman.yaml")
		if err := os.WriteFile(cfgPath, []byte("version: 1\nkill_switch:\n  api_token_file: token\n"), 0o600); err != nil {
			t.Fatalf("write cfg: %v", err)
		}

		var out1 bytes.Buffer
		cmd1 := CheckCmd()
		cmd1.SetOut(&out1)
		cmd1.SetArgs([]string{"--config", cfgPath})
		if err := cmd1.Execute(); err != nil {
			t.Fatalf("check without resolve failed: %v", err)
		}
		if !strings.Contains(out1.String(), "[ADVISORY]") {
			t.Fatalf("expected advisory when runtime credentials not resolved:\n%s", out1.String())
		}

		var out2 bytes.Buffer
		cmd2 := CheckCmd()
		cmd2.SetOut(&out2)
		cmd2.SetArgs([]string{"--config", cfgPath, "--resolve-runtime-credentials"})
		if err := cmd2.Execute(); err != nil {
			t.Fatalf("check with resolve failed: %v", err)
		}
		if strings.Contains(out2.String(), "[ADVISORY]") {
			t.Fatalf("did not expect token advisory after resolving credentials:\n%s", out2.String())
		}
	})

	t.Run("invalid config returns ExitConfig", func(t *testing.T) {
		dir := t.TempDir()
		bad := filepath.Join(dir, "bad.yaml")
		if err := os.WriteFile(bad, []byte("version: 1\nmode: broken\n"), 0o600); err != nil {
			t.Fatalf("write bad: %v", err)
		}
		var out, errBuf bytes.Buffer
		cmd := CheckCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		cmd.SetArgs([]string{"--config", bad})
		err := cmd.Execute()
		if err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitConfig {
			t.Fatalf("expected ExitConfig, got err=%v code=%d", err, cliutil.ExitCodeOf(err))
		}
	})

	t.Run("url scan blocks SSRF metadata and returns ExitSecurity", func(t *testing.T) {
		var out bytes.Buffer
		cmd := CheckCmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"--url", "http://169.254.169.254/latest/meta-data/"})
		err := cmd.Execute()
		if err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitSecurity {
			t.Fatalf("expected ExitSecurity, got err=%v code=%d", err, cliutil.ExitCodeOf(err))
		}
		if !strings.Contains(out.String(), "Result:  BLOCKED") {
			t.Fatalf("expected BLOCKED verdict in output:\n%s", out.String())
		}
	})
}

func TestTestCmd_OfflineVectorsAndFailOnGap(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	cmd := TestCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("watchman test failed: %v\nout:\n%s", err, out.String())
	}
	var rep testReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Failed != 0 || rep.Passed < 10 {
		t.Fatalf("unexpected self-test report: %+v", rep)
	}

	// Config disabling response scanning must trigger --fail-on-gap.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "noresp.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\nresponse_scanning:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdGap := TestCmd()
	cmdGap.SetOut(&bytes.Buffer{})
	cmdGap.SetArgs([]string{"--config", cfgPath, "--fail-on-gap"})
	if err := cmdGap.Execute(); !errors.Is(err, ErrGapsDetected) {
		t.Fatalf("expected ErrGapsDetected, got %v", err)
	}
}
