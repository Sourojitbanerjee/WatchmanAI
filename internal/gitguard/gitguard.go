// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package gitguard scans unified git diffs (added lines only) for leaked
// credentials, BIP-39 seed phrases, canary tokens, and invisible Unicode
// smuggling prior to commit or pull request merge.
package gitguard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/filescan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// ErrFindings signals that git diff scanning detected one or more issues.
var ErrFindings = errors.New("git diff security findings detected")

// Finding records a redacted secret or invisible-Unicode hit in an added diff line.
type Finding struct {
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Col      int    `json:"col,omitempty"`
	Scanner  string `json:"scanner"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
	Evidence string `json:"evidence,omitempty"`
}

// Result summarizes one diff scan invocation.
type Result struct {
	LinesScanned int       `json:"lines_scanned"`
	Findings     []Finding `json:"findings"`
}

// ScanDiffText parses unified git diff text and inspects ONLY added lines (+)
// so secret deletions do not create false positives.
func ScanDiffText(ctx context.Context, cfg *config.Config, diff string) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		cfg = config.Defaults()
	}
	sc, err := scanner.New(cfg)
	if err != nil {
		return Result{}, fmt.Errorf("gitguard: create scanner: %w", err)
	}
	defer sc.Close()

	var res Result
	var curFile string
	newLine := 0
	inHunk := false

	s := bufio.NewScanner(strings.NewReader(diff))
	// Support long minified single-line diffs up to 4 MiB per line.
	s.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for s.Scan() {
		line := s.Text()
		switch {
		case strings.HasPrefix(line, "diff --git "):
			inHunk = false
			continue
		case strings.HasPrefix(line, "+++ "):
			target := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			if target == "/dev/null" {
				curFile = ""
			} else {
				curFile = strings.TrimPrefix(target, "b/")
			}
			inHunk = false
			continue
		case strings.HasPrefix(line, "@@ "):
			n, ok := parseHunkNewStart(line)
			if ok {
				newLine = n
				inHunk = true
			}
			continue
		}
		if !inHunk || curFile == "" {
			continue
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			added := line[1:]
			res.LinesScanned++
			inspectAddedLine(ctx, sc, curFile, newLine, added, &res)
			newLine++
		} else if strings.HasPrefix(line, " ") {
			newLine++
		}
		// Lines starting with '-' or '\' do not advance the new-file line counter.
	}
	if err := s.Err(); err != nil {
		return res, fmt.Errorf("gitguard: reading diff: %w", err)
	}
	return res, nil
}

func inspectAddedLine(ctx context.Context, sc *scanner.Scanner, path string, lineNum int, content string, res *Result) {
	// 1. DLP / canary / seed phrase inspection (never stores raw secret text).
	dlp := sc.ScanTextForDLP(ctx, content)
	if !dlp.Clean {
		for _, f := range dlp.Findings("gitguard_dlp", path) {
			res.Findings = append(res.Findings, Finding{
				Path:     path,
				Line:     lineNum,
				Scanner:  "dlp",
				RuleID:   f.RuleID,
				Severity: f.Severity,
				Reason:   f.Reason,
				Evidence: f.RedactedEvidence,
			})
		}
	}

	// 2. Invisible Unicode, bidi override, and tag-smuggling checks.
	for _, hf := range filescan.ScanText(path, content) {
		if hf.Severity == filescan.SeverityLow {
			continue
		}
		res.Findings = append(res.Findings, Finding{
			Path:     path,
			Line:     lineNum,
			Col:      hf.Col,
			Scanner:  "filescan",
			RuleID:   hf.Name,
			Severity: string(hf.Severity),
			Reason:   fmt.Sprintf("%s %s (%s)", hf.CodePoint, hf.Name, hf.Category),
		})
	}
}

// RunGitDiff executes `git diff --no-ext-diff --no-color -U0 ...` safely using
// direct argv (never a shell). Rejects leading-dash revision specs to block
// git option injection.
func RunGitDiff(ctx context.Context, dir string, staged bool, revRange string) (string, error) {
	args := []string{"diff", "--no-ext-diff", "--no-color", "-U0"}
	if staged {
		args = append(args, "--cached")
	}
	if trimmed := strings.TrimSpace(revRange); trimmed != "" {
		if strings.HasPrefix(trimmed, "-") {
			return "", fmt.Errorf("gitguard: invalid revision range %q (must not start with '-')", trimmed)
		}
		args = append(args, trimmed)
	}
	args = append(args, "--")
	cmd := exec.CommandContext(ctx, "git", args...)
	if strings.TrimSpace(dir) != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("gitguard: git diff failed: %w", err)
	}
	return string(out), nil
}

func parseHunkNewStart(header string) (int, bool) {
	plusIdx := strings.IndexByte(header, '+')
	if plusIdx < 0 {
		return 0, false
	}
	rest := header[plusIdx+1:]
	end := strings.IndexAny(rest, ", ")
	if end >= 0 {
		rest = rest[:end]
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
