// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package generate

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cli/presets"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestGenerateConfigCommands(t *testing.T) {
	t.Parallel()

	t.Run("list flag", func(t *testing.T) {
		var out bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"config", "--list"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("--list failed: %v", err)
		}
		if !strings.Contains(out.String(), "balanced") {
			t.Fatalf("unexpected --list output:\n%s", out.String())
		}
	})

	t.Run("stdout and file output for all presets", func(t *testing.T) {
		dir := t.TempDir()
		for _, name := range presets.All {
			var out bytes.Buffer
			cmd := Cmd()
			cmd.SetOut(&out)
			cmd.SetArgs([]string{"config", "--preset", name})
			if err := cmd.Execute(); err != nil {
				t.Fatalf("stdout generate %q: %v", name, err)
			}
			if _, err := config.LoadBytes(out.Bytes()); err != nil {
				t.Fatalf("generated stdout preset %q invalid: %v", name, err)
			}

			filePath := filepath.Join(dir, name+".yaml")
			var errBuf bytes.Buffer
			cmd2 := Cmd()
			cmd2.SetOut(&bytes.Buffer{})
			cmd2.SetErr(&errBuf)
			cmd2.SetArgs([]string{"config", "--preset", name, "-o", filePath})
			if err := cmd2.Execute(); err != nil {
				t.Fatalf("file generate %q: %v", name, err)
			}
			if runtime.GOOS != "windows" {
				info, err := os.Stat(filePath)
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("expected 0600 on %s, got err=%v perm=%v", filePath, err, info.Mode().Perm())
				}
			}
		}
	})

	t.Run("unknown preset rejected", func(t *testing.T) {
		cmd := Cmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"config", "--preset", "bogus"})
		if err := cmd.Execute(); err == nil {
			t.Fatal("expected unknown preset to fail")
		}
	})
}
