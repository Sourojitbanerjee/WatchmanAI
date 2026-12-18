// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinRegistryCompleteAndValid(t *testing.T) {
	t.Parallel()
	reg := Builtin()
	if err := reg.Validate(); err != nil {
		t.Fatalf("builtin registry invalid: %v", err)
	}
	entries := reg.Entries()
	if len(entries) != 27 {
		t.Fatalf("builtin path count = %d, want 27", len(entries))
	}
	seen := map[string]bool{}
	for i, p := range entries {
		if seen[p.ID] {
			t.Fatalf("duplicate path id %q", p.ID)
		}
		seen[p.ID] = true
		if i > 0 && entries[i-1].ID >= p.ID {
			t.Fatalf("entries are not sorted: %q >= %q", entries[i-1].ID, p.ID)
		}
		if len(p.Components) == 0 && (p.Classification == FullyEnforced || p.Classification == PartiallyEnforced || p.Classification == ObservedOnly) {
			t.Fatalf("path %q missing enforcement components", p.ID)
		}
		if p.Classification == PartiallyEnforced {
			if len(p.MissingControls()) == 0 {
				t.Fatalf("partial path %q does not expose missing controls", p.ID)
			}
			if strings.TrimSpace(p.Notes) == "" {
				t.Fatalf("partial path %q has no gap notes", p.ID)
			}
		}
		if p.Classification == Unsupported && strings.TrimSpace(p.UnsupportedReason) == "" {
			t.Fatalf("unsupported path %q has no reason", p.ID)
		}
		if p.Classification == Unprotected || p.Classification == Unsupported {
			if len(p.MissingControls()) == 0 {
				t.Fatalf("%s path %q has no visible gaps", p.Classification, p.ID)
			}
		}
	}

	analysis, err := Analyze(reg)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if analysis.Metrics.TotalPaths != 27 {
		t.Fatalf("TotalPaths = %d, want 27", analysis.Metrics.TotalPaths)
	}
	if analysis.Metrics.FullyEnforced != 18 || analysis.Metrics.PartiallyEnforced != 3 ||
		analysis.Metrics.ObservedOnly != 0 || analysis.Metrics.Unprotected != 3 ||
		analysis.Metrics.Unsupported != 3 || analysis.Metrics.NotApplicable != 0 {
		t.Fatalf("unexpected metrics: %+v", analysis.Metrics)
	}
	if analysis.Metrics.EnforcementGaps != 62 {
		t.Fatalf("EnforcementGaps = %d, want 62", analysis.Metrics.EnforcementGaps)
	}
	if sum := analysis.Metrics.FullyEnforced + analysis.Metrics.PartiallyEnforced + analysis.Metrics.ObservedOnly +
		analysis.Metrics.Unprotected + analysis.Metrics.Unsupported + analysis.Metrics.NotApplicable; sum != analysis.Metrics.TotalPaths {
		t.Fatalf("classification counts sum %d != total %d", sum, analysis.Metrics.TotalPaths)
	}
}

func TestBuiltinCodePathsExist(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	for _, p := range Builtin().Entries() {
		for _, cp := range p.CodePaths {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(cp))); err != nil {
				t.Errorf("path %q references missing code path %q: %v", p.ID, cp, err)
			}
		}
	}
}

func TestBuiltinDeterministicOutput(t *testing.T) {
	t.Parallel()
	a := Builtin().CanonicalJSON
	b := Builtin().CanonicalJSON
	ja, err := a()
	if err != nil {
		t.Fatal(err)
	}
	jb, err := b()
	if err != nil {
		t.Fatal(err)
	}
	if string(ja) != string(jb) {
		t.Fatal("CanonicalJSON is not deterministic")
	}
	ana1, err := Analyze(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	ana2, err := Analyze(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	ja2, _ := ana1.JSON()
	jb2, _ := ana2.JSON()
	if string(ja2) != string(jb2) {
		t.Fatal("Analyze JSON is not deterministic")
	}

	// Registration order must not affect canonical output.
	reg := New()
	paths := builtinPaths()
	for i := len(paths) - 1; i >= 0; i-- {
		if err := reg.Register(paths[i]); err != nil {
			t.Fatalf("register reverse order: %v", err)
		}
	}
	jc, err := reg.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(jc) != string(ja) {
		t.Fatal("canonical output depends on registration order")
	}
	// Mutating returned entries must not mutate registry state.
	got := reg.Entries()
	got[0].Components = append(got[0].Components, "mutated")
	re := reg.Entries()
	for _, c := range re[0].Components {
		if c == "mutated" {
			t.Fatal("Entries exposed internal slice")
		}
	}
}

func fullTestPath() Path {
	p := Path{
		ID:             "test.full",
		Name:           "test path",
		Transport:      "https",
		Protocol:       "HTTP/1.1",
		Direction:      "outbound",
		Scope:          ScopeAgentNetwork,
		Classification: FullyEnforced,
		Components:     []string{"test.component"},
		Capabilities:   Capabilities{TLS: true, Redirects: true, Stream: true},
		Controls: Controls{
			Observed: true, DestinationPolicy: true, Detection: true, PromptInjection: true,
			SecretDLP: true, DecisionEnforcement: true, Evidence: true, SessionIsolation: true,
			Lifecycle: true, RedirectSafety: true, TLSVerification: true, StreamBoundaryInspection: true,
		},
	}
	p.NotApplicable = nonApplicableControls(p)
	return p
}

func TestRegistryRejectsInvalidRegistrations(t *testing.T) {
	t.Parallel()
	base := fullTestPath()
	if err := New().Register(base); err != nil {
		t.Fatalf("baseline full path rejected: %v", err)
	}
	cases := []struct {
		name string
		edit func(*Path)
	}{
		{"empty id", func(p *Path) { p.ID = "" }},
		{"invalid id", func(p *Path) { p.ID = "Bad ID!" }},
		{"missing name", func(p *Path) { p.Name = "" }},
		{"missing transport", func(p *Path) { p.Transport = "" }},
		{"missing protocol", func(p *Path) { p.Protocol = "" }},
		{"missing direction", func(p *Path) { p.Direction = "" }},
		{"invalid scope", func(p *Path) { p.Scope = Scope("bogus") }},
		{"invalid classification", func(p *Path) { p.Classification = Classification("PROTECTED") }},
		{"fully with missing control", func(p *Path) { p.Controls.SecretDLP = false }},
		{"fully with no components", func(p *Path) { p.Components = nil }},
		{"partial with no missing", func(p *Path) { p.Classification = PartiallyEnforced; p.Notes = "claimed gap" }},
		{"partial missing notes", func(p *Path) {
			p.Classification = PartiallyEnforced
			p.Controls.SecretDLP = false
		}},
		{"partial with no applied controls", func(p *Path) {
			p.Classification = PartiallyEnforced
			p.Notes = "no enforcement"
			p.Controls = Controls{}
		}},
		{"unprotected claiming detection", func(p *Path) {
			p.Classification = Unprotected
			p.Notes = "unprotected"
			p.Controls = Controls{Detection: true}
		}},
		{"unprotected with observed", func(p *Path) {
			p.Classification = Unprotected
			p.Notes = "unprotected"
			p.Controls = Controls{Observed: true}
		}},
		{"unsupported without reason", func(p *Path) {
			p.Classification = Unsupported
			p.Notes = "unsupported"
			p.Controls = Controls{}
		}},
		{"unsupported with no missing", func(p *Path) {
			p.Classification = Unsupported
			p.Notes = "unsupported"
			p.UnsupportedReason = "not implemented"
		}},
		{"observed only claiming decision", func(p *Path) {
			p.Classification = ObservedOnly
			p.Notes = "observed"
			p.Controls = Controls{Observed: true, DecisionEnforcement: true}
		}},
		{"required control not applicable", func(p *Path) {
			p.NotApplicable = append(p.NotApplicable, ControlSecretDLP)
		}},
		{"non-required control applied", func(p *Path) {
			p.Capabilities.Stream = false
			p.Controls.StreamBoundaryInspection = true
			p.NotApplicable = nonApplicableControls(*p)
		}},
		{"unknown not applicable", func(p *Path) {
			p.NotApplicable = append(p.NotApplicable, Control("bogus"))
		}},
		{"duplicate not applicable", func(p *Path) {
			p.Capabilities.Redirects = false
			p.NotApplicable = nonApplicableControls(*p)
			p.NotApplicable = append(p.NotApplicable, p.NotApplicable[0])
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := clonePath(base)
			tc.edit(&p)
			if err := New().Register(p); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Duplicate identifier must fail.
	reg := New()
	if err := reg.Register(base); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(base); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate error, got %v", err)
	}
}

func TestCheckUntrackedCallSites(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package sample
import "net"
func dial() { _, _ = net.Dial("tcp", "example.com:443") }
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	// Empty registry finds the untracked call site.
	findings, err := CheckUntrackedCallSites(dir, New())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Category != "untracked_outbound_connection" || findings[0].File != "sample.go" {
		t.Fatalf("unexpected untracked findings: %+v", findings)
	}
	// Registering the file as a code path clears the finding.
	p := fullTestPath()
	p.ID = "test.sample"
	p.CodePaths = []string{"sample.go"}
	reg := New()
	if err := reg.Register(p); err != nil {
		t.Fatal(err)
	}
	findings, err = CheckUntrackedCallSites(dir, reg)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected tracked file to clear finding, got %+v", findings)
	}
}

func TestRepositoryHasNoUntrackedOutboundCallSites(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	findings, err := CheckUntrackedCallSites(root, Builtin())
	if err != nil {
		t.Fatalf("call-site audit failed: %v", err)
	}
	if len(findings) != 0 {
		for _, f := range findings {
			t.Errorf("untracked outbound call site: %s", f.Message)
		}
		t.Fatalf("found %d untracked outbound call-site files", len(findings))
	}
}
