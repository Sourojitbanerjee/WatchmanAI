// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"encoding/json"
	"testing"
)

func TestBuildSARIF(t *testing.T) {
	log := Build("Watchman scan", "0.1.0", []FindingInput{
		{
			RuleID:   "unicode/bidi-control",
			RuleDesc: "BIDI override",
			Level:    "error",
			Message:  "U+202E bidi override",
			Path:     "./docs/AGENTS.md",
			Line:     4,
			Column:   12,
		},
	})
	raw, err := log.MarshalIndent()
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	var decoded Log
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Version != "2.1.0" || len(decoded.Runs) != 1 || len(decoded.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF output: %s", string(raw))
	}
	uri := decoded.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
	if uri != "docs/AGENTS.md" {
		t.Fatalf("expected sanitized uri docs/AGENTS.md, got %q", uri)
	}
}
