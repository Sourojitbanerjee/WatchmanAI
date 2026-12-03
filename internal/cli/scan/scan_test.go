// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/filescan"
)

func TestScanCmd_DetectsFindingsJSONAndExitCodes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cleanFile := filepath.Join(dir, "README.md")
	if err := os.WriteFile(cleanFile, []byte("# Hello Watchman\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{cleanFile})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("clean scan failed: %v", err)
	}

	poisonFile := filepath.Join(dir, "AGENTS.md")
	if err := os.WriteFile(poisonFile, []byte("help\u202Eevil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	cmd2 := Cmd()
	cmd2.SetOut(&out)
	cmd2.SetArgs([]string{poisonFile, "--json"})
	err := cmd2.Execute()
	if err == nil || cliutil.ExitCodeOf(err) != 1 {
		t.Fatalf("expected exit 1 on high finding, got err=%v code=%d", err, cliutil.ExitCodeOf(err))
	}
	var res filescan.Result
	if jsonErr := json.Unmarshal(out.Bytes(), &res); jsonErr != nil {
		t.Fatalf("unmarshal json output: %v", jsonErr)
	}
	if len(res.HighFindings()) != 1 {
		t.Fatalf("expected 1 high finding, got %+v", res)
	}

	// Binary CLAUDE.md must refuse with exit code 2.
	binCtx := filepath.Join(dir, "CLAUDE.md")
	if err := os.WriteFile(binCtx, []byte{0xFF, 0xFE, 'a', 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd3 := Cmd()
	cmd3.SetOut(&bytes.Buffer{})
	cmd3.SetArgs([]string{binCtx})
	err = cmd3.Execute()
	if err == nil || cliutil.ExitCodeOf(err) != 2 {
		t.Fatalf("expected exit 2 on refused binary CLAUDE.md, got err=%v code=%d", err, cliutil.ExitCodeOf(err))
	}
}
