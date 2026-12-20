// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"strings"
	"testing"
)

func TestPhase811ResourceLimitAndPolicyDriftMetrics(t *testing.T) {
	tel, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	tel.IncResourceLimitHit("fetch", "http_sem")
	tel.IncPolicyDriftAlert("config_hash")

	rendered := tel.Registry.Render()
	for _, want := range []string{
		`watchman_resource_limit_hits_total{transport="fetch",resource="http_sem"} 1`,
		`watchman_policy_drift_alerts_total{component="config_hash"} 1`,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected metric %q in rendered output:\n%s", want, rendered)
		}
	}
}
