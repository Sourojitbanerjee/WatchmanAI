// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Finding is one actionable enforcement gap produced by the coverage checker.
type Finding struct {
	PathID   string  `json:"path_id,omitempty"`
	Group    string  `json:"group,omitempty"`
	File     string  `json:"file,omitempty"`
	Control  Control `json:"control,omitempty"`
	Category string  `json:"category"`
	Severity string  `json:"severity"`
	Message  string  `json:"message"`
}

// Metrics contains deterministic coverage counts.
type Metrics struct {
	TotalPaths        int `json:"discovered_network_paths"`
	FullyEnforced     int `json:"fully_enforced"`
	PartiallyEnforced int `json:"partially_enforced"`
	ObservedOnly      int `json:"observed_only"`
	Unprotected       int `json:"unprotected"`
	Unsupported       int `json:"unsupported"`
	NotApplicable     int `json:"not_applicable"`
	EnforcementGaps   int `json:"enforcement_gaps"`
}

// Analysis is the deterministic result of validating and checking a registry.
type Analysis struct {
	Metrics  Metrics   `json:"metrics"`
	Entries  []Path    `json:"entries"`
	Findings []Finding `json:"findings"`
}

// JSON renders the analysis deterministically for auditing.
func (a Analysis) JSON() ([]byte, error) {
	return json.MarshalIndent(a, "", "  ")
}

func gapCategory(c Control) string {
	switch c {
	case ControlObserved:
		return "untracked_outbound_connection"
	case ControlDestinationPolicy:
		return "network_path_without_enforcement"
	case ControlDetection:
		return "missing_detection"
	case ControlPromptInjection:
		return "prompt_injection_bypass"
	case ControlSecretDLP:
		return "secret_detection_bypass"
	case ControlDecisionEnforcement:
		return "decision_not_enforced"
	case ControlEvidence:
		return "incomplete_evidence"
	case ControlSessionIsolation:
		return "missing_session_isolation"
	case ControlLifecycle:
		return "missing_connection_cleanup"
	case ControlRedirectSafety:
		return "redirect_safety_gap"
	case ControlTLSVerification:
		return "tls_verification_gap"
	case ControlStreamBoundaryInspection:
		return "stream_boundary_bypass"
	default:
		return "missing_enforcement"
	}
}

func gapSeverity(p Path, c Control) string {
	if p.Classification == Unprotected || p.Classification == Unsupported || p.Classification == ObservedOnly {
		return "critical"
	}
	switch c {
	case ControlDecisionEnforcement, ControlPromptInjection, ControlSecretDLP, ControlRedirectSafety,
		ControlTLSVerification, ControlStreamBoundaryInspection:
		return "high"
	default:
		return "medium"
	}
}

func gapMessage(p Path, c Control) string {
	var b strings.Builder
	fmt.Fprintf(&b, "path %s (%s) is %s and does not apply required control %s", p.ID, p.Name, p.Classification, c)
	if p.Classification == Unsupported && p.UnsupportedReason != "" {
		fmt.Fprintf(&b, ": %s", p.UnsupportedReason)
	}
	return b.String()
}

// Analyze validates the registry and computes deterministic coverage findings.
// Missing controls are derived from control metadata, so an entry cannot hide a
// gap by omitting a narrative description.
func Analyze(reg *Registry) (Analysis, error) {
	if reg == nil {
		return Analysis{}, fmt.Errorf("egress: nil registry")
	}
	entries := reg.Entries()
	a := Analysis{Entries: entries}
	byGroup := map[string][]Path{}
	for _, p := range entries {
		switch p.Classification {
		case FullyEnforced:
			a.Metrics.FullyEnforced++
		case PartiallyEnforced:
			a.Metrics.PartiallyEnforced++
		case ObservedOnly:
			a.Metrics.ObservedOnly++
		case Unprotected:
			a.Metrics.Unprotected++
		case Unsupported:
			a.Metrics.Unsupported++
		case NotApplicable:
			a.Metrics.NotApplicable++
		}
		a.Metrics.TotalPaths++
		if p.Group != "" {
			byGroup[p.Group] = append(byGroup[p.Group], p)
		}
		for _, c := range p.MissingControls() {
			a.Findings = append(a.Findings, Finding{
				PathID:   p.ID,
				Group:    p.Group,
				Control:  c,
				Category: gapCategory(c),
				Severity: gapSeverity(p, c),
				Message:  gapMessage(p, c),
			})
		}
	}

	groupNames := make([]string, 0, len(byGroup))
	for g := range byGroup {
		groupNames = append(groupNames, g)
	}
	sort.Strings(groupNames)
	for _, g := range groupNames {
		paths := byGroup[g]
		if len(paths) < 2 {
			continue
		}
		sort.Slice(paths, func(i, j int) bool { return paths[i].ID < paths[j].ID })
		for _, c := range allControls {
			var appliedIDs, missingIDs []string
			for _, p := range paths {
				if p.Controls.applied(c) {
					appliedIDs = append(appliedIDs, p.ID)
					continue
				}
				if containsControl(p.MissingControls(), c) {
					missingIDs = append(missingIDs, p.ID)
				}
			}
			if len(appliedIDs) == 0 || len(missingIDs) == 0 {
				continue
			}
			a.Findings = append(a.Findings, Finding{
				Group:    g,
				Control:  c,
				Category: "inconsistent_enforcement_across_transports",
				Severity: "high",
				Message: fmt.Sprintf("equivalent transport group %q is inconsistent for control %s: applied by %s, missing on %s",
					g, c, strings.Join(appliedIDs, ", "), strings.Join(missingIDs, ", ")),
			})
		}
	}

	sort.Slice(a.Findings, func(i, j int) bool {
		if a.Findings[i].PathID != a.Findings[j].PathID {
			return a.Findings[i].PathID < a.Findings[j].PathID
		}
		if a.Findings[i].Group != a.Findings[j].Group {
			return a.Findings[i].Group < a.Findings[j].Group
		}
		if a.Findings[i].Control != a.Findings[j].Control {
			return a.Findings[i].Control < a.Findings[j].Control
		}
		if a.Findings[i].Category != a.Findings[j].Category {
			return a.Findings[i].Category < a.Findings[j].Category
		}
		return a.Findings[i].Message < a.Findings[j].Message
	})
	a.Metrics.EnforcementGaps = len(a.Findings)
	return a, nil
}

// HasFinding reports whether any finding matches category and pathID.
func (a Analysis) HasFinding(category, pathID string) bool {
	for _, f := range a.Findings {
		if f.Category == category && (pathID == "" || f.PathID == pathID) {
			return true
		}
	}
	return false
}

// MaxSeverity returns the highest severity in the analysis.
func (a Analysis) MaxSeverity() string {
	rank := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	max := ""
	for _, f := range a.Findings {
		if rank[f.Severity] > rank[max] {
			max = f.Severity
		}
	}
	return max
}
