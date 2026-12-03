// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package skillscan

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/filescan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// Scan discovers skills under opts.Paths (or DefaultPaths when empty), checks
// hidden Unicode via filescan, evaluates direct/co-occurring dangerous combos,
// optionally runs DLP + prompt-injection inspection on inspected skill files,
// and optionally writes or verifies a baseline lockfile.
func Scan(opts Options) (Result, error) {
	inputs, err := discoverSkills(opts.Paths)
	if err != nil {
		return Result{}, err
	}
	allowlist, err := loadAllowlist(opts.AllowlistFile)
	if err != nil {
		return Result{}, err
	}
	now := time.Now()

	refreshLock := opts.Baseline || opts.Update
	useLock := opts.LockFile != "" && !opts.InventoryOnly && !refreshLock
	var lock LockFile
	if useLock {
		lock, err = LoadLock(opts.LockFile)
		if err != nil {
			return Result{}, err
		}
	}
	baselined := lock.baselinedCombos()

	result := Result{LockFile: opts.LockFile}
	var hiddenPaths, oversizePaths []string
	var uninspectable []uninspectableRef
	for _, input := range inputs {
		skill := buildSkill(input, opts.IncludeDeps)
		if !opts.InventoryOnly {
			skill.Combos = detectCombos(input)
		}
		result.Skills = append(result.Skills, skill)
		result.FilesScanned += len(input.scanFiles)
		hiddenPaths = append(hiddenPaths, input.scanFiles...)
		oversizePaths = append(oversizePaths, input.oversize...)
		uninspectable = append(uninspectable, input.uninspectable...)
	}
	sort.Slice(result.Skills, func(i, j int) bool { return result.Skills[i].ID < result.Skills[j].ID })

	var hidden filescan.Result
	if !opts.InventoryOnly || refreshLock {
		scanned, err := filescan.ScanPaths(uniqueStrings(hiddenPaths), filescan.Options{IncludeDepDirs: opts.IncludeDeps})
		if err != nil {
			return Result{}, fmt.Errorf("hidden-instruction scan: %w", err)
		}
		hidden = scanned
	}
	for _, skip := range hidden.Skipped {
		uninspectable = append(uninspectable, uninspectableRef{path: skip.Path, reason: skip.Reason})
	}
	for _, refused := range hidden.Refused {
		uninspectable = append(uninspectable, uninspectableRef{path: refused.Path, reason: refused.Reason})
	}

	if !opts.InventoryOnly {
		if !refreshLock {
			result.Findings = append(result.Findings, comboFindings(result.Skills, baselined, allowlist, now)...)
		}

		for _, finding := range hidden.Findings {
			result.Findings = append(result.Findings, Finding{
				Kind:     FindingHidden,
				Severity: mapHiddenSeverity(finding.Severity),
				Message:  "hidden Unicode/control character flagged by file scan",
				Evidence: []Evidence{{
					Path:    finding.Path,
					Line:    finding.Line,
					Pattern: fmt.Sprintf("%s %s", finding.CodePoint, finding.Category),
				}},
			})
		}
		for _, path := range uniqueStrings(oversizePaths) {
			result.Findings = append(result.Findings, Finding{
				Kind:     FindingOversize,
				Severity: SeverityHigh,
				Message:  fmt.Sprintf("file exceeds the %d-byte scan limit and was not scanned", maxScanFileBytes),
				Evidence: []Evidence{{Path: path}},
			})
		}
		seenUninspectable := make(map[string]struct{}, len(uninspectable))
		for _, ref := range uninspectable {
			if _, ok := seenUninspectable[ref.path]; ok {
				continue
			}
			seenUninspectable[ref.path] = struct{}{}
			result.Findings = append(result.Findings, Finding{
				Kind:     FindingUninspectable,
				Severity: SeverityHigh,
				Message:  "path was not scanned and its content is therefore unknown: " + ref.reason,
				Evidence: []Evidence{{Path: ref.path}},
			})
		}

		if !opts.SkipContentScan {
			contentFindings, err := scanSkillContent(inputs, opts.Scanner)
			if err != nil {
				return Result{}, fmt.Errorf("skill content scan: %w", err)
			}
			result.Findings = append(result.Findings, contentFindings...)
		}
	}

	if useLock {
		result.Findings = append(result.Findings, diffLock(lock, result.Skills)...)
	}
	if refreshLock {
		if result.LockFile == "" {
			result.LockFile = DefaultLockFile()
		}
		if len(oversizePaths) > 0 || len(uninspectable) > 0 {
			result.LockRefused = true
			sortFindings(result.Findings)
			return result, nil
		}
		if err := SaveLock(result.LockFile, BuildLock(result.Skills, now)); err != nil {
			return Result{}, err
		}
	}
	sortFindings(result.Findings)
	return result, nil
}

func scanSkillContent(inputs []skillInput, s *scanner.Scanner) ([]Finding, error) {
	if s == nil {
		cfg := config.Defaults()
		cfg.ResponseScanning.Enabled = true
		var err error
		s, err = scanner.New(cfg)
		if err != nil {
			return nil, err
		}
	}

	ctx := context.Background()
	var findings []Finding
	for _, input := range inputs {
		for _, f := range input.files {
			dlpRes := s.ScanTextForDLP(ctx, f.raw)
			if !dlpRes.Clean {
				for _, m := range dlpRes.Matches {
					findings = append(findings, Finding{
						Kind:     FindingSecret,
						Severity: mapDLPSeverity(m.Severity),
						SkillID:  input.id,
						Message:  fmt.Sprintf("embedded secret/sensitive material detected by DLP (%s)", m.PatternName),
						Evidence: []Evidence{{Path: f.path, Pattern: m.PatternName}},
					})
				}
			}

			respRes := s.ScanResponse(ctx, f.raw)
			if !respRes.Clean {
				for _, m := range respRes.Matches {
					findings = append(findings, Finding{
						Kind:     FindingInjection,
						Severity: SeverityHigh,
						SkillID:  input.id,
						Message:  fmt.Sprintf("prompt injection directive detected (%s)", m.PatternName),
						Evidence: []Evidence{{Path: f.path, Pattern: m.PatternName}},
					})
				}
				for _, m := range respRes.WarnedMatches {
					findings = append(findings, Finding{
						Kind:     FindingInjection,
						Severity: SeverityMedium,
						SkillID:  input.id,
						Message:  fmt.Sprintf("prompt injection directive warned (%s)", m.PatternName),
						Evidence: []Evidence{{Path: f.path, Pattern: m.PatternName}},
					})
				}
				if respRes.StegoDetected {
					findings = append(findings, Finding{
						Kind:     FindingHidden,
						Severity: SeverityMedium,
						SkillID:  input.id,
						Message:  "excessive Unicode combining marks (Zalgo steganography) detected",
						Evidence: []Evidence{{Path: f.path, Pattern: "zalgo_stego"}},
					})
				}
			}
		}
	}
	return findings, nil
}

func mapDLPSeverity(sev string) Severity {
	switch sev {
	case config.SeverityCritical, config.SeverityHigh:
		return SeverityHigh
	case config.SeverityMedium:
		return SeverityMedium
	default:
		return SeverityLow
	}
}

func comboFindings(skills []Skill, baselined map[string]struct{}, allowlist Allowlist, now time.Time) []Finding {
	var findings []Finding
	matched := map[string]struct{}{}
	for _, skill := range skills {
		for _, combo := range skill.Combos {
			entry, hasEntry := allowlist.entry(combo.Fingerprint)
			if hasEntry {
				matched[combo.Fingerprint] = struct{}{}
			}
			if _, ok := baselined[combo.Fingerprint]; ok {
				continue
			}
			if hasEntry {
				if entry.suppresses(now) {
					continue
				}
				findings = append(findings, Finding{
					Kind:        FindingAllowlist,
					Severity:    SeverityLow,
					SkillID:     skill.ID,
					Fingerprint: combo.Fingerprint,
					Message:     "allowlist entry inactive (missing justification or expired); combination resurfaced",
				})
			}
			findings = append(findings, Finding{
				Kind:        FindingCombination,
				Severity:    combo.Severity,
				SkillID:     skill.ID,
				Combo:       combo.Kind,
				Fingerprint: combo.Fingerprint,
				Message:     combo.Message,
				Evidence:    combo.Evidence,
			})
		}
	}
	for _, entry := range allowlist.Allow {
		if _, ok := matched[entry.Fingerprint]; ok {
			continue
		}
		findings = append(findings, Finding{
			Kind:        FindingAllowlist,
			Severity:    SeverityLow,
			Fingerprint: entry.Fingerprint,
			Message:     "allowlist entry does not match any current combination (stale; remove or re-review)",
		})
	}
	return findings
}

func mapHiddenSeverity(sev filescan.Severity) Severity {
	switch sev {
	case filescan.SeverityLow:
		return SeverityLow
	case filescan.SeverityMed:
		return SeverityMedium
	case filescan.SeverityHigh:
		return SeverityHigh
	default:
		return SeverityMedium
	}
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.SkillID != b.SkillID {
			return a.SkillID < b.SkillID
		}
		if a.Severity != b.Severity {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Message < b.Message
	})
}

func uniqueStrings(items []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

// WriteReport renders skill inventory, findings, and lock disposition to w.
func (r Result) WriteReport(w io.Writer) {
	bw := bufio.NewWriter(w)
	defer func() { _ = bw.Flush() }()
	for _, skill := range r.Skills {
		_, _ = fmt.Fprintf(bw, "%s inventory: %d capabilities, %d referenced file(s)\n",
			skill.ID, len(skill.Capabilities), len(skill.ReferencedFiles))
		for _, capability := range skill.Capabilities {
			_, _ = fmt.Fprintf(bw, "  %s: %d evidence item(s)\n", capability.Kind, len(capability.Evidence))
		}
	}
	for _, finding := range r.Findings {
		_, _ = fmt.Fprintf(bw, "%s [%s] %s", finding.Kind, finding.Severity, finding.Message)
		if finding.SkillID != "" {
			_, _ = fmt.Fprintf(bw, " (%s)", finding.SkillID)
		}
		if finding.Combo != "" {
			_, _ = fmt.Fprintf(bw, " combo=%s", finding.Combo)
		}
		if finding.Fingerprint != "" {
			_, _ = fmt.Fprintf(bw, " fingerprint=%s", finding.Fingerprint)
		}
		_, _ = bw.WriteString("\n")
		for _, ev := range finding.Evidence {
			_, _ = fmt.Fprintf(bw, "  - %s\n", ev.String())
		}
	}
	_, _ = fmt.Fprintf(bw, "scanned %d file(s), %d skill(s), %d finding(s)\n",
		r.FilesScanned, len(r.Skills), len(r.Findings))
	switch {
	case r.LockRefused:
		_, _ = fmt.Fprintf(bw,
			"lock NOT written to %s: content went unscanned, so a baseline would record an inventory that was never established\n",
			r.LockFile)
	case r.LockFile != "":
		_, _ = fmt.Fprintf(bw, "lock file: %s\n", r.LockFile)
	}
}
