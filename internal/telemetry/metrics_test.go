// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"strings"
	"testing"
)

func TestRegistryRenderAndTypes(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Counter("test_total", "Total things.", "kind"); err != nil {
		t.Fatal(err)
	}
	if err := reg.Gauge("test_depth", "Depth.", "kind"); err != nil {
		t.Fatal(err)
	}
	if err := reg.Histogram("test_latency_seconds", "Latency.", "kind"); err != nil {
		t.Fatal(err)
	}
	reg.Inc("test_total", "a")
	reg.Inc("test_total", "a")
	reg.Set("test_depth", 7, "a")
	reg.Observe("test_latency_seconds", 0.03, "a")

	out := reg.Render()
	for _, want := range []string{
		"# TYPE test_total counter",
		`test_total{kind="a"} 2`,
		`test_depth{kind="a"} 7`,
		`test_latency_seconds_count{kind="a"} 1`,
		`test_latency_seconds_bucket{kind="a",le="+Inf"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("exposition missing %q:\n%s", want, out)
		}
	}
}

func TestRegistryRejectsUnboundedLabels(t *testing.T) {
	reg := NewRegistry()
	for _, label := range []string{"url", "session_id", "agent_id", "target", "token", "request_id"} {
		if err := reg.Counter("bad_total", "Bad.", label); err == nil {
			t.Fatalf("unbounded label %q accepted", label)
		}
	}
}

func TestRegistryBoundsCardinality(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Counter("bounded_total", "Bounded.", "value"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxSeriesPerMetric*2; i++ {
		reg.Inc("bounded_total", strings.Repeat("x", i%8)+itoa(i))
	}
	if !reg.Overflowed() {
		t.Fatal("overflow was not detected")
	}
	if got := reg.SeriesCount(); got > maxSeriesPerMetric+1 {
		t.Fatalf("series count %d exceeds bound", got)
	}
	if !strings.Contains(reg.Render(), `value="other"`) {
		t.Fatal("overflow bucket missing from exposition")
	}
}

func TestRegistryUnknownMetricIsIgnored(t *testing.T) {
	reg := NewRegistry()
	reg.Inc("missing_total", "a")
	reg.Set("missing_gauge", 1)
	reg.Observe("missing_hist", 1)
	if reg.Render() != "" {
		t.Fatal("unknown metrics must not appear")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}
