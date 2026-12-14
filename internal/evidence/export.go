// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
)

const (
	// ExportFormatJSON exports a single structured JSON summary report + events.
	ExportFormatJSON = "json"
	// ExportFormatJSONL exports newline-delimited event records alongside a summary file.
	ExportFormatJSONL = "jsonl"
)

// TimeRange records earliest and latest timestamps observed across exported events.
type TimeRange struct {
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`
}

// ExportReport captures verification state, action verdict counters, chain gaps,
// and an explicit cryptographic authenticity summary for external auditors.
type ExportReport struct {
	FormatVersion               int             `json:"format_version"`
	GeneratedAt                 string          `json:"generated_at"`
	SourcePath                  string          `json:"source_path"`
	VerificationStatus          Status          `json:"verification_status"`
	AuthenticityVerified        bool            `json:"authenticity_verified"`
	ChainIntact                 bool            `json:"chain_intact"`
	VerificationSummary         string          `json:"verification_summary"`
	TrustedKeyFingerprints      []string        `json:"trusted_key_fingerprints,omitempty"`
	TotalEvents                 int             `json:"total_events"`
	AllowedActions              int             `json:"allowed_actions"`
	BlockedActions              int             `json:"blocked_actions"`
	WarningEvents               int             `json:"warning_events"`
	ApprovalRequiredActions     int             `json:"approval_required_actions"`
	ContainmentEvents           int             `json:"containment_events"`
	KillSwitchEvents            int             `json:"kill_switch_events"`
	VerifiedEvents              int             `json:"verified_events"`
	UnverifiedEvents            int             `json:"unverified_events"`
	InvalidEvidenceCount        int             `json:"invalid_evidence_count"`
	MissingOrBrokenChainEntries int             `json:"missing_or_broken_chain_entries"`
	TimeRange                   TimeRange       `json:"time_range"`
	Anomalies                   []Anomaly       `json:"anomalies,omitempty"`
	Events                      []VerifiedEvent `json:"events,omitempty"`
}

// ExportOptions configures filtering and output writing for evidence export.
type ExportOptions struct {
	Verify        VerifyOptions
	Format        string // "json" (default) or "jsonl"
	OutputPath    string // directory or explicit file path
	From          time.Time
	To            time.Time
	VerdictFilter decision.Verdict
	Now           func() time.Time
}

// BuildExportReport constructs an ExportReport directly from a verification Result,
// preserving every distinction between verified, unverified, and invalid evidence.
func BuildExportReport(res Result, opts ExportOptions) ExportReport {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	filtered := make([]VerifiedEvent, 0, len(res.Events))
	var rep TimeRange
	var allowedCnt, blockedCnt, warnCnt, apvCnt, containCnt, ksCnt int

	for _, ev := range res.Events {
		if opts.VerdictFilter != "" && ev.Receipt.Verdict != opts.VerdictFilter {
			continue
		}
		if !opts.From.IsZero() || !opts.To.IsZero() {
			ts, err := time.Parse(time.RFC3339Nano, ev.Receipt.Timestamp)
			if err != nil {
				continue
			}
			if !opts.From.IsZero() && ts.Before(opts.From) {
				continue
			}
			if !opts.To.IsZero() && ts.After(opts.To) {
				continue
			}
		}

		filtered = append(filtered, ev)
		if ev.Receipt.Timestamp != "" {
			if rep.Start == "" || ev.Receipt.Timestamp < rep.Start {
				rep.Start = ev.Receipt.Timestamp
			}
			if rep.End == "" || ev.Receipt.Timestamp > rep.End {
				rep.End = ev.Receipt.Timestamp
			}
		}
		switch ev.Receipt.Verdict {
		case decision.VerdictAllow:
			allowedCnt++
		case decision.VerdictWarn:
			warnCnt++
		case decision.VerdictBlock:
			blockedCnt++
		case decision.VerdictRequireApproval:
			apvCnt++
		case decision.VerdictContain:
			containCnt++
		case decision.VerdictKillSwitch:
			ksCnt++
		}
	}

	if rep.Start == "" && opts.VerdictFilter == "" && opts.From.IsZero() && opts.To.IsZero() {
		rep.Start = res.StartTime
		rep.End = res.EndTime
	}

	// Never drop total/invalid counts or upgrade AuthenticityVerified even when filtered.
	report := ExportReport{
		FormatVersion:               1,
		GeneratedAt:                 nowFn().UTC().Format(time.RFC3339Nano),
		SourcePath:                  res.SourcePath,
		VerificationStatus:          res.Status,
		AuthenticityVerified:        res.AuthenticityVerified && res.Status == StatusValid,
		ChainIntact:                 res.ChainIntact,
		VerificationSummary:         res.Summary,
		TrustedKeyFingerprints:      res.TrustedKeyFingerprints,
		TotalEvents:                 len(filtered),
		AllowedActions:              allowedCnt,
		BlockedActions:              blockedCnt,
		WarningEvents:               warnCnt,
		ApprovalRequiredActions:     apvCnt,
		ContainmentEvents:           containCnt,
		KillSwitchEvents:            ksCnt,
		VerifiedEvents:              countFilteredVerified(filtered),
		UnverifiedEvents:            countFilteredUnverified(filtered),
		InvalidEvidenceCount:        res.InvalidEvents,
		MissingOrBrokenChainEntries: res.ChainBreaks,
		TimeRange:                   rep,
		Anomalies:                   res.Anomalies,
		Events:                      filtered,
	}
	return report
}

func countFilteredVerified(evs []VerifiedEvent) int {
	n := 0
	for _, ev := range evs {
		if ev.CryptographicValid {
			n++
		}
	}
	return n
}

func countFilteredUnverified(evs []VerifiedEvent) int {
	n := 0
	for _, ev := range evs {
		if !ev.CryptographicValid && ev.AuthenticityStatus != StatusInvalid {
			n++
		}
	}
	return n
}

// Export verifies sourcePath and writes formatted JSON or JSONL reports to opts.OutputPath.
func Export(sourcePath string, opts ExportOptions) (ExportReport, []string, error) {
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = ExportFormatJSON
	}
	if format != ExportFormatJSON && format != ExportFormatJSONL {
		return ExportReport{}, nil, fmt.Errorf("evidence export: unsupported format %q (want json or jsonl)", opts.Format)
	}
	if strings.TrimSpace(opts.OutputPath) == "" {
		return ExportReport{}, nil, fmt.Errorf("evidence export: output path is required")
	}

	res, err := VerifyPath(sourcePath, opts.Verify)
	if err != nil {
		return ExportReport{}, nil, err
	}
	report := BuildExportReport(res, opts)

	cleanOut := filepath.Clean(opts.OutputPath)
	outIsFile := strings.HasSuffix(strings.ToLower(cleanOut), "."+format)
	if !outIsFile {
		if linfo, serr := os.Lstat(cleanOut); serr == nil {
			if linfo.Mode()&os.ModeSymlink != 0 {
				return ExportReport{}, nil, fmt.Errorf("evidence export: refusing symlink output path %q", cleanOut)
			}
			if !linfo.IsDir() {
				outIsFile = true
			}
		} else if os.IsNotExist(serr) {
			if mkErr := os.MkdirAll(cleanOut, 0o700); mkErr != nil {
				return ExportReport{}, nil, mkErr
			}
		} else {
			return ExportReport{}, nil, serr
		}
	} else {
		if linfo, serr := os.Lstat(cleanOut); serr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return ExportReport{}, nil, fmt.Errorf("evidence export: refusing symlink output file %q", cleanOut)
		}
		parent := filepath.Dir(cleanOut)
		if parent != "" && parent != "." {
			if mkErr := os.MkdirAll(parent, 0o700); mkErr != nil {
				return ExportReport{}, nil, mkErr
			}
		}
	}

	var written []string
	switch format {
	case ExportFormatJSON:
		target := cleanOut
		if !outIsFile {
			target = filepath.Join(cleanOut, "evidence-report.json")
		}
		if err := ensureNonSymlinkOutput(target); err != nil {
			return ExportReport{}, nil, err
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return ExportReport{}, nil, err
		}
		if err := atomicfile.Write(target, buf.Bytes(), 0o600); err != nil {
			return ExportReport{}, nil, err
		}
		written = append(written, target)

	case ExportFormatJSONL:
		eventsTarget := cleanOut
		summaryTarget := ""
		if !outIsFile {
			eventsTarget = filepath.Join(cleanOut, "events.jsonl")
			summaryTarget = filepath.Join(cleanOut, "evidence-summary.json")
		}
		if err := ensureNonSymlinkOutput(eventsTarget); err != nil {
			return ExportReport{}, nil, err
		}
		if summaryTarget != "" {
			if err := ensureNonSymlinkOutput(summaryTarget); err != nil {
				return ExportReport{}, nil, err
			}
		}
		var lines bytes.Buffer
		if outIsFile {
			// Single JSONL file includes an initial report metadata header line.
			headerReport := report
			headerReport.Events = nil
			hBytes, err := marshalCompact(struct {
				RecordType string `json:"record_type"`
				ExportReport
			}{RecordType: "summary", ExportReport: headerReport})
			if err != nil {
				return ExportReport{}, nil, err
			}
			lines.Write(hBytes)
		}
		for _, ev := range report.Events {
			lBytes, err := marshalCompact(struct {
				RecordType string `json:"record_type"`
				VerifiedEvent
			}{RecordType: "event", VerifiedEvent: ev})
			if err != nil {
				return ExportReport{}, nil, err
			}
			lines.Write(lBytes)
		}
		if err := atomicfile.Write(eventsTarget, lines.Bytes(), 0o600); err != nil {
			return ExportReport{}, nil, err
		}
		written = append(written, eventsTarget)

		if summaryTarget != "" {
			summaryOnly := report
			summaryOnly.Events = nil
			var sBuf bytes.Buffer
			enc := json.NewEncoder(&sBuf)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(summaryOnly); err != nil {
				return ExportReport{}, nil, err
			}
			if err := atomicfile.Write(summaryTarget, sBuf.Bytes(), 0o600); err != nil {
				return ExportReport{}, nil, err
			}
			written = append(written, summaryTarget)
		}
	}

	return report, written, nil
}

func ensureNonSymlinkOutput(path string) error {
	if linfo, err := os.Lstat(filepath.Clean(path)); err == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("evidence export: refusing symlink output file %q", path)
	}
	return nil
}

func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
