// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
)

func runCLI(args ...string) (string, string, error) {
	var stdout, stderr bytes.Buffer
	cmd := cli.RootCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	out, _, err := runCLI("version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	for _, want := range []string{"watchman version", "build date:", "git commit:", "go version:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("version output missing %q:\n%s", want, out)
		}
	}
}

func TestGroupingCommandRejectsUnknownSubcommand(t *testing.T) {
	t.Parallel()

	_, _, err := runCLI("generate", "nonexistent")
	if err == nil {
		t.Fatal("expected unknown subcommand under 'generate' to fail")
	}
}

func TestGenerateAndCheckRoundTrip(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "watchman.yaml")

	_, stderr, err := runCLI("generate", "config", "--preset", "strict", "-o", outPath)
	if err != nil {
		t.Fatalf("generate config failed: %v", err)
	}
	if !strings.Contains(stderr, outPath) {
		t.Fatalf("expected stderr path confirmation, got %q", stderr)
	}

	out, _, err := runCLI("check", "--config", outPath)
	if err != nil {
		t.Fatalf("check generated config failed: %v", err)
	}
	if !strings.Contains(out, "Config validation: OK") || !strings.Contains(out, "Mode:                  strict") {
		t.Fatalf("unexpected check output:\n%s", out)
	}

	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("version: 99\n"), 0o600); err != nil {
		t.Fatalf("write bad yaml: %v", err)
	}
	_, _, err = runCLI("check", "--config", badPath)
	if err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitConfig {
		t.Fatalf("expected ExitConfig (%d), got err=%v code=%d", cliutil.ExitConfig, err, cliutil.ExitCodeOf(err))
	}
}

func TestPhase2CommandsRegisteredAndGroupingGuarded(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"approve", "canary", "check", "contain", "evidence", "exec", "explain", "generate", "killswitch", "mcp", "presets", "rules", "run", "sandbox", "scan", "signing", "skill-scan", "tls", "version"} {
		if _, _, err := runCLI(name, "--help"); err != nil {
			t.Fatalf("command %q help failed: %v", name, err)
		}
	}
	for _, parent := range []string{"approve", "contain", "evidence", "killswitch", "mcp", "rules", "sandbox", "signing", "generate", "tls"} {
		if _, _, err := runCLI(parent, "unknown-subcommand"); err == nil {
			t.Fatalf("expected grouping command %q to reject unknown subcommand", parent)
		}
	}
}
