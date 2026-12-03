// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package filescan

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanText_DetectsBidiTagsZeroWidthAndControls(t *testing.T) {
	text := "\uFEFF# Header\nhello\u200Bworld\n\u202Eevil\n\U000E0061\x07\n"
	findings := ScanText("CLAUDE.md", text)
	if len(findings) != 5 {
		t.Fatalf("expected 5 findings, got %d: %+v", len(findings), findings)
	}

	// Leading BOM must be downgraded to SeverityLow.
	if findings[0].CodePoint != "U+FEFF" || findings[0].Severity != SeverityLow || findings[0].Line != 1 || findings[0].Col != 1 {
		t.Fatalf("unexpected BOM finding: %+v", findings[0])
	}
	if findings[1].Category != CategoryZeroWidth || findings[1].Severity != SeverityHigh || findings[1].Line != 2 {
		t.Fatalf("unexpected zero-width finding: %+v", findings[1])
	}
	if findings[2].Category != CategoryBidi || findings[2].Severity != SeverityHigh || findings[2].Line != 3 {
		t.Fatalf("unexpected bidi finding: %+v", findings[2])
	}
	if findings[3].Category != CategoryTag || findings[3].Severity != SeverityHigh || findings[3].Line != 4 {
		t.Fatalf("unexpected tag finding: %+v", findings[3])
	}
	if findings[4].Category != CategoryControl || findings[4].Severity != SeverityMed || findings[4].Line != 4 {
		t.Fatalf("unexpected control finding: %+v", findings[4])
	}
}

func TestClassifyContent_SmallZeroWidthTextNotMislabeledBinary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "SKILL.md")
	// Short file with a zero-width space must remain classified as text and be scanned.
	if err := os.WriteFile(path, []byte("ok\u200Bx"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ScanPaths([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 1 || len(res.HighFindings()) != 1 {
		t.Fatalf("expected 1 file scanned and 1 high finding, got scanned=%d high=%d skipped=%+v refused=%+v",
			res.FilesScanned, len(res.HighFindings()), res.Skipped, res.Refused)
	}
}

func TestScanPaths_RefusesBinaryContextFileAndSkipsBinaryAsset(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte{0xFF, 0xFE, 'h', 0, 'i', 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SOUL.md"), []byte{0x80, 0x81, 0x82, 0x83}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "logo.bin"), []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ScanPaths([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Refused) != 2 {
		t.Fatalf("expected 2 refused context files, got %+v", res.Refused)
	}
	if len(res.Skipped) != 1 || filepath.Base(res.Skipped[0].Path) != "logo.bin" {
		t.Fatalf("expected 1 skipped binary asset, got %+v", res.Skipped)
	}
}

func TestScanPaths_ExcludeDepDirsAndIncludeOverride(t *testing.T) {
	dir := t.TempDir()
	nm := filepath.Join(dir, "node_modules", "pkg")
	if err := os.MkdirAll(nm, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nm, "AGENTS.md"), []byte("bad\u202Etext"), 0o600); err != nil {
		t.Fatal(err)
	}

	resDefault, err := ScanPaths([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if resDefault.FilesScanned != 0 {
		t.Fatalf("expected 0 files with dep dirs excluded, got %d", resDefault.FilesScanned)
	}

	resDep, err := ScanPaths([]string{dir}, Options{IncludeDepDirs: true})
	if err != nil {
		t.Fatal(err)
	}
	if resDep.FilesScanned != 1 || len(resDep.HighFindings()) != 1 {
		t.Fatalf("expected dep AGENTS.md scanned and flagged, got %+v", resDep)
	}
}

func TestScanPaths_OversizeAndReportFormatting(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "AGENTS.md")
	if err := os.WriteFile(p, []byte(strings.Repeat("a", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ScanPaths([]string{p}, Options{MaxFileBytes: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Refused) != 1 {
		t.Fatalf("expected oversize AGENTS.md refused, got %+v", res.Refused)
	}
	var buf bytes.Buffer
	res.WriteReport(bufio.NewWriter(&buf))
	out := buf.String()
	if !strings.Contains(out, "REFUSED") || !strings.Contains(out, "1 refused") {
		t.Fatalf("expected REFUSED output in report, got:\n%s", out)
	}
}
