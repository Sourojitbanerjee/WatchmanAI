// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"testing"
)

func TestEveryFullyEnforcedPathHasEnforcementMetadata(t *testing.T) {
	t.Parallel()
	analysis, err := Analyze(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range Builtin().Entries() {
		if p.Classification != FullyEnforced {
			continue
		}
		if len(p.MissingControls()) != 0 {
			t.Errorf("FULLY_ENFORCED path %q has missing controls %v", p.ID, p.MissingControls())
		}
		if len(p.Components) == 0 {
			t.Errorf("FULLY_ENFORCED path %q has no enforcement components", p.ID)
		}
		for _, c := range requiredControls(p) {
			if !p.Controls.applied(c) {
				t.Errorf("FULLY_ENFORCED path %q does not apply required control %q", p.ID, c)
			}
		}
		for _, f := range analysis.Findings {
			if f.PathID == p.ID {
				t.Errorf("FULLY_ENFORCED path %q produced gap finding: %+v", p.ID, f)
			}
		}
	}
}

func TestPartiallyEnforcedPathsExposeMissingControls(t *testing.T) {
	t.Parallel()
	reg := Builtin()
	analysis, err := Analyze(reg)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range reg.Entries() {
		if p.Classification != PartiallyEnforced {
			continue
		}
		missing := p.MissingControls()
		if len(missing) == 0 {
			t.Errorf("partial path %q does not expose missing controls", p.ID)
		}
		for _, c := range missing {
			if !analysis.HasFinding(gapCategory(c), p.ID) {
				t.Errorf("partial path %q missing control %q has no finding", p.ID, c)
			}
			found := false
			for _, f := range analysis.Findings {
				if f.PathID == p.ID && f.Control == c && f.Category == gapCategory(c) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("partial path %q missing control %q has no matching finding", p.ID, c)
			}
		}
	}
	for _, id := range []string{"proxy.fetch.http", "proxy.forward.http", "proxy.connect.mitm", "mcp.http.bridge.sse"} {
		p, ok := reg.Get(id)
		if !ok {
			t.Fatalf("expected path %q in builtin registry", id)
		}
		if p.Classification != FullyEnforced {
			t.Errorf("path %q classification = %s, want FULLY_ENFORCED", id, p.Classification)
		}
		if len(p.MissingControls()) != 0 {
			t.Errorf("path %q still has missing controls %v", id, p.MissingControls())
		}
	}
	if analysis.HasFinding("inconsistent_enforcement_across_transports", "") {
		t.Error("unexpected built-in cross-transport inconsistency after Phase 8.3 fixes")
	}
}

func TestUnprotectedPathsCannotClaimProtection(t *testing.T) {
	t.Parallel()
	reg := Builtin()
	analysis, err := Analyze(reg)
	if err != nil {
		t.Fatal(err)
	}
	unprotected := 0
	for _, p := range reg.Entries() {
		if p.Classification != Unprotected {
			continue
		}
		unprotected++
		if len(p.MissingControls()) == 0 {
			t.Errorf("UNPROTECTED path %q has no missing controls", p.ID)
		}
		if len(p.Components) != 0 {
			t.Errorf("UNPROTECTED path %q claims components: %v", p.ID, p.Components)
		}
		for _, c := range allControls {
			if p.Controls.applied(c) {
				t.Errorf("UNPROTECTED path %q claims applied control %q", p.ID, c)
			}
		}
		if !analysis.HasFinding("untracked_outbound_connection", p.ID) {
			t.Errorf("UNPROTECTED path %q has no untracked-connection finding", p.ID)
		}
		if !analysis.HasFinding("decision_not_enforced", p.ID) {
			t.Errorf("UNPROTECTED path %q has no decision-not-enforced finding", p.ID)
		}
		// Relabelling an unprotected path as FULLY_ENFORCED must fail validation.
		bad := p
		bad.Classification = FullyEnforced
		if err := New().Register(bad); err == nil {
			t.Errorf("UNPROTECTED path %q was accepted as FULLY_ENFORCED", p.ID)
		}
	}
	if unprotected != 3 {
		t.Fatalf("UNPROTECTED path count = %d, want 3", unprotected)
	}
}

func TestUnsupportedPathsAreExplicitAndNotSecure(t *testing.T) {
	t.Parallel()
	reg := Builtin()
	analysis, err := Analyze(reg)
	if err != nil {
		t.Fatal(err)
	}
	unsupported := 0
	for _, p := range reg.Entries() {
		if p.Classification != Unsupported {
			continue
		}
		unsupported++
		if p.UnsupportedReason == "" || p.Notes == "" {
			t.Errorf("UNSUPPORTED path %q lacks reason/notes", p.ID)
		}
		if !analysis.HasFinding("decision_not_enforced", p.ID) {
			t.Errorf("UNSUPPORTED path %q has no enforcement gap finding", p.ID)
		}
		if len(p.Components) != 0 {
			t.Errorf("UNSUPPORTED path %q falsely claims components", p.ID)
		}
		bad := p
		bad.Classification = FullyEnforced
		bad.Controls = Controls{
			Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
			SecretDLP: true, DecisionEnforcement: true, Evidence: true, SessionIsolation: true, Lifecycle: true,
		}
		bad.NotApplicable = nonApplicableControls(bad)
		if err := New().Register(bad); err == nil {
			t.Errorf("UNSUPPORTED path %q was accepted as FULLY_ENFORCED", p.ID)
		}
	}
	if unsupported != 3 {
		t.Fatalf("UNSUPPORTED path count = %d, want 3", unsupported)
	}
}

func TestEnforcementGapCategoriesDetectAllRequiredClasses(t *testing.T) {
	t.Parallel()
	// Built-in gaps remain visible and are derived from metadata.
	builtinAnalysis, err := Analyze(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	if len(builtinAnalysis.Findings) != builtinAnalysis.Metrics.EnforcementGaps {
		t.Errorf("finding count %d != metrics.EnforcementGaps %d", len(builtinAnalysis.Findings), builtinAnalysis.Metrics.EnforcementGaps)
	}
	if builtinAnalysis.Metrics.EnforcementGaps == 0 {
		t.Error("expected visible built-in enforcement gaps")
	}
	if builtinAnalysis.MaxSeverity() != "critical" {
		t.Errorf("expected critical max severity, got %q", builtinAnalysis.MaxSeverity())
	}

	// The checker must still detect every required gap category. Built-in
	// redirect/evidence/stream/cross-transport gaps were closed in Phase 8.3, so
	// exercise those categories with synthetic registries.
	full := fullTestPath()
	full.ID = "synthetic.full"
	full.Group = "synthetic_group"

	partial := fullTestPath()
	partial.ID = "synthetic.partial"
	partial.Group = "synthetic_group"
	partial.Classification = PartiallyEnforced
	partial.Notes = "synthetic coverage gap"
	partial.Controls = Controls{Observed: true}
	partial.NotApplicable = nonApplicableControls(partial)

	unobserved := fullTestPath()
	unobserved.ID = "synthetic.unobserved"
	unobserved.Group = ""
	unobserved.Classification = PartiallyEnforced
	unobserved.Notes = "synthetic observation gap"
	unobserved.Controls.Observed = false
	unobserved.NotApplicable = nonApplicableControls(unobserved)

	reg := New()
	for _, p := range []Path{full, partial, unobserved} {
		if err := reg.Register(p); err != nil {
			t.Fatalf("register synthetic path %q: %v", p.ID, err)
		}
	}
	analysis, err := Analyze(reg)
	if err != nil {
		t.Fatal(err)
	}
	required := []string{
		"network_path_without_enforcement",
		"missing_detection",
		"prompt_injection_bypass",
		"secret_detection_bypass",
		"decision_not_enforced",
		"incomplete_evidence",
		"untracked_outbound_connection",
		"inconsistent_enforcement_across_transports",
		"missing_session_isolation",
		"missing_connection_cleanup",
		"redirect_safety_gap",
		"tls_verification_gap",
		"stream_boundary_bypass",
	}
	seen := map[string]bool{}
	for _, f := range analysis.Findings {
		seen[f.Category] = true
		if f.Severity == "" || f.Message == "" {
			t.Errorf("finding missing severity/message: %+v", f)
		}
	}
	for _, cat := range required {
		if !seen[cat] {
			t.Errorf("gap category %q not produced by checker", cat)
		}
	}
}

func TestRegistryCannotHideMissingControl(t *testing.T) {
	t.Parallel()
	// A path that claims FULLY_ENFORCED but has a required control false must be
	// rejected; missing controls are derived from booleans, not prose.
	p := fullTestPath()
	p.Controls.PromptInjection = false
	if err := New().Register(p); err == nil {
		t.Fatal("expected registration error for hidden prompt-injection gap")
	}
	// A path that tries to declare prompt injection not-applicable on an agent
	// scope must be rejected.
	p2 := fullTestPath()
	p2.Controls.PromptInjection = false
	p2.NotApplicable = append(p2.NotApplicable, ControlPromptInjection)
	if err := New().Register(p2); err == nil {
		t.Fatal("expected error marking required prompt_injection not_applicable")
	}
}
