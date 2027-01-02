// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package gitguard

import (
	"context"
	"strings"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestScanDiffTextOnlyAddedLines(t *testing.T) {
	// Removed secret (-) must NOT trigger; added secret (+) and bidi rune MUST trigger.
	fakeRemoved := "AKIA" + "IOSFODNN7EXAMPLE"
	fakeAdded := "ghp_" + "1234567890abcdefghij1234567890abcdef"
	diff := strings.Join([]string{
		"diff --git a/app.go b/app.go",
		"--- a/app.go",
		"+++ b/app.go",
		"@@ -1,2 +1,3 @@",
		"-old := \"" + fakeRemoved + "\"",
		" ok := \"hello\"",
		"+tok := \"" + fakeAdded + "\"",
		"+note := \"safe\u202Eevil\"",
		"",
	}, "\n")

	res, err := ScanDiffText(context.Background(), config.Defaults(), diff)
	if err != nil {
		t.Fatalf("ScanDiffText: %v", err)
	}
	if res.LinesScanned != 2 {
		t.Fatalf("LinesScanned = %d, want 2", res.LinesScanned)
	}
	var sawDLP, sawUnicode bool
	for _, f := range res.Findings {
		if f.Scanner == "dlp" && f.Line == 2 {
			sawDLP = true
			if strings.Contains(f.Evidence, fakeAdded) || strings.Contains(f.Reason, fakeAdded) {
				t.Fatalf("raw secret leaked in gitguard finding: %+v", f)
			}
		}
		if f.Scanner == "filescan" && f.Line == 3 {
			sawUnicode = true
		}
	}
	if !sawDLP || !sawUnicode {
		t.Fatalf("expected both DLP(line 2) and Unicode(line 3), got %+v", res.Findings)
	}

	// Leading-dash revRange rejected to prevent git option injection.
	if _, err := RunGitDiff(context.Background(), "", false, "--output=/tmp/pwn"); err == nil {
		t.Fatal("expected rejection of leading-dash revRange")
	}
}
