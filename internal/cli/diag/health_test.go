// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

func writeHealthConfig(t *testing.T, evidenceDir string, extra string) string {
	t.Helper()
	root := t.TempDir()
	cfgPath := filepath.Join(root, "watchman.yaml")
	doc := "version: 1\nevidence:\n  enabled: true\n  storage_path: " + evidenceDir + "\n" + extra
	if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func runHealth(t *testing.T, cfgPath string, liveness bool) (healthReport, int, error) {
	t.Helper()
	cmd := HealthCmd()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	out := &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(&bytes.Buffer{})
	args := []string{"-c", cfgPath, "--json"}
	if liveness {
		args = append(args, "--liveness")
	}
	cmd.SetArgs(args)
	err := cmd.Execute()
	var report healthReport
	if json.Valid(out.Bytes()) {
		if jerr := json.Unmarshal(out.Bytes(), &report); jerr != nil {
			t.Fatalf("decode health output: %v (%s)", jerr, out.String())
		}
	}
	code := 0
	if err != nil {
		code = cliutil.ExitCodeOf(err)
	}
	return report, code, err
}

func TestHealthReadyWithWritableEvidence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeHealthConfig(t, dir, "")
	report, code, err := runHealth(t, cfgPath, false)
	if err != nil || code != 0 {
		t.Fatalf("expected ready, got code=%d err=%v", code, err)
	}
	if !report.Ready || report.Status != "ready" {
		t.Fatalf("unexpected report: %+v", report)
	}
	if _, statErr := os.Stat(filepath.Join(dir, healthProbe)); !os.IsNotExist(statErr) {
		t.Fatalf("health probe file was not removed")
	}
}

func TestHealthNotReadyOnOpenPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeHealthConfig(t, dir, "")
	report, code, err := runHealth(t, cfgPath, false)
	if err == nil || code != 1 {
		t.Fatalf("expected not ready exit 1, got code=%d err=%v", code, err)
	}
	if report.Ready || report.Status != "not_ready" {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestHealthNotReadyOnMissingSigningKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeHealthConfig(t, dir, "  signing_key_path: /nonexistent/watchman-signing.key\n")
	report, code, _ := runHealth(t, cfgPath, false)
	if code != 1 || report.Ready {
		t.Fatalf("missing signing key must fail readiness: code=%d report=%+v", code, report)
	}
}

func TestHealthLivenessIgnoresEvidenceState(t *testing.T) {
	cfgPath := writeHealthConfig(t, "/nonexistent/evidence", "")
	report, code, err := runHealth(t, cfgPath, true)
	if err != nil || code != 0 {
		t.Fatalf("liveness must not depend on evidence storage: code=%d err=%v", code, err)
	}
	if !report.Live || len(report.Checks) != 0 {
		t.Fatalf("unexpected liveness report: %+v", report)
	}
}

func TestHealthLivenessDoesNotReadSecretFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeHealthConfig(t, dir, "kill_switch:\n  api_token_file: /nonexistent/admin_token\n")

	report, code, err := runHealth(t, cfgPath, true)
	if err != nil || code != 0 || !report.Live {
		t.Fatalf("liveness must not depend on secret files: code=%d err=%v", code, err)
	}

	// Readiness resolves runtime credentials, so the missing token must fail it.
	_, readyCode, _ := runHealth(t, cfgPath, false)
	if readyCode == 0 {
		t.Fatal("readiness accepted a missing admin token file")
	}
}

func TestHealthInvalidConfigExitsConfigCode(t *testing.T) {
	root := t.TempDir()
	cfgPath := filepath.Join(root, "bad.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\nmode: nonsense\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, code, err := runHealth(t, cfgPath, false)
	if err == nil || code != 2 {
		t.Fatalf("expected config exit code 2, got code=%d err=%v", code, err)
	}
}
