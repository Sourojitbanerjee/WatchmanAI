// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package telemetry implements Watchman's Prometheus metrics, structured
// export events, and SIEM exporters with bounded cardinality and redaction.
package telemetry

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	// maxSeriesPerMetric caps distinct label combinations per metric family.
	maxSeriesPerMetric = 512
	// overflowLabelValue collapses unmatched high-cardinality values.
	overflowLabelValue = "other"
)

// unboundedLabelNames are rejected because they would create unbounded series.
var unboundedLabelNames = map[string]struct{}{
	"url": {}, "target": {}, "session_id": {}, "agent_id": {}, "user": {}, "user_id": {},
	"request_id": {}, "receipt_id": {}, "event_id": {}, "host": {}, "path": {}, "tool": {},
	"tool_name": {}, "token": {}, "error": {}, "message": {}, "ip": {}, "client_ip": {},
}

// Registry holds bounded metric families for text exposition.
type Registry struct {
	mu       sync.Mutex
	families map[string]*family
	order    []string
}

type family struct {
	name       string
	help       string
	kind       string // counter | gauge | histogram
	labelNames []string
	series     map[string]*series
	overflow   bool
}

type series struct {
	labels  []string
	value   float64
	count   uint64
	sum     float64
	buckets []uint64
}

// HistogramBuckets are the fixed latency buckets used by Watchman.
var HistogramBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// NewRegistry constructs an empty metrics registry.
func NewRegistry() *Registry {
	return &Registry{families: map[string]*family{}}
}

func (r *Registry) define(name, help, kind string, labelNames ...string) error {
	if r == nil {
		return fmt.Errorf("telemetry: nil registry")
	}
	if !validMetricName(name) {
		return fmt.Errorf("telemetry: invalid metric name %q", name)
	}
	for _, l := range labelNames {
		if _, bad := unboundedLabelNames[strings.ToLower(l)]; bad {
			return fmt.Errorf("telemetry: label %q is not permitted on metric %q (unbounded cardinality)", l, name)
		}
		if !validLabelName(l) {
			return fmt.Errorf("telemetry: invalid label name %q", l)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.families[name]; exists {
		return fmt.Errorf("telemetry: metric %q already defined", name)
	}
	r.families[name] = &family{
		name:       name,
		help:       help,
		kind:       kind,
		labelNames: append([]string(nil), labelNames...),
		series:     map[string]*series{},
	}
	r.order = append(r.order, name)
	return nil
}

// Counter defines a monotonically increasing metric family.
func (r *Registry) Counter(name, help string, labels ...string) error {
	return r.define(name, help, "counter", labels...)
}

// Gauge defines a settable metric family.
func (r *Registry) Gauge(name, help string, labels ...string) error {
	return r.define(name, help, "gauge", labels...)
}

// Histogram defines a latency histogram family.
func (r *Registry) Histogram(name, help string, labels ...string) error {
	return r.define(name, help, "histogram", labels...)
}

func (r *Registry) seriesFor(name string, values []string) (*family, *series, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fam, ok := r.families[name]
	if !ok {
		return nil, nil, fmt.Errorf("telemetry: unknown metric %q", name)
	}
	if len(values) != len(fam.labelNames) {
		return nil, nil, fmt.Errorf("telemetry: metric %q expects %d label values, got %d", name, len(fam.labelNames), len(values))
	}
	key := strings.Join(values, "\x00")
	s, exists := fam.series[key]
	if !exists {
		if len(fam.series) >= maxSeriesPerMetric {
			// Collapse additional label combinations instead of growing forever.
			fam.overflow = true
			vals := make([]string, len(values))
			for i := range vals {
				vals[i] = overflowLabelValue
			}
			key = strings.Join(vals, "\x00")
			values = vals
			if s, exists = fam.series[key]; !exists {
				s = &series{labels: append([]string(nil), values...)}
				fam.series[key] = s
			}
			return fam, s, nil
		}
		s = &series{labels: append([]string(nil), values...)}
		fam.series[key] = s
	}
	return fam, s, nil
}

// Inc increments a counter by 1.
func (r *Registry) Inc(name string, values ...string) {
	r.Add(name, 1, values...)
}

// Add increases a counter or gauge by delta.
func (r *Registry) Add(name string, delta float64, values ...string) {
	_, s, err := r.seriesFor(name, values)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.value += delta
}

// Set assigns a gauge value.
func (r *Registry) Set(name string, value float64, values ...string) {
	_, s, err := r.seriesFor(name, values)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.value = value
}

// Observe adds one observation to a histogram.
func (r *Registry) Observe(name string, value float64, values ...string) {
	fam, s, err := r.seriesFor(name, values)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if fam.kind != "histogram" {
		return
	}
	if s.buckets == nil {
		s.buckets = make([]uint64, len(HistogramBuckets)+1)
	}
	for i, b := range HistogramBuckets {
		if value <= b {
			s.buckets[i]++
		}
	}
	s.buckets[len(HistogramBuckets)]++
	s.sum += value
	s.count++
}

// Overflowed reports whether any family dropped series into the overflow bucket.
func (r *Registry) Overflowed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.families {
		if f.overflow {
			return true
		}
	}
	return false
}

// Render writes the Prometheus text exposition format.
func (r *Registry) Render() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, name := range r.order {
		fam := r.families[name]
		fmt.Fprintf(&b, "# HELP %s %s\n", fam.name, escapeHelp(fam.help))
		fmt.Fprintf(&b, "# TYPE %s %s\n", fam.name, fam.kind)
		keys := make([]string, 0, len(fam.series))
		for k := range fam.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := fam.series[k]
			switch fam.kind {
			case "histogram":
				if s.buckets == nil {
					s.buckets = make([]uint64, len(HistogramBuckets)+1)
				}
				for i, le := range HistogramBuckets {
					fmt.Fprintf(&b, "%s_bucket%s %d\n", fam.name, renderLabels(fam.labelNames, s.labels, "le", strconv.FormatFloat(le, 'g', -1, 64)), s.buckets[i])
				}
				fmt.Fprintf(&b, "%s_bucket%s %d\n", fam.name, renderLabels(fam.labelNames, s.labels, "le", "+Inf"), s.buckets[len(HistogramBuckets)])
				fmt.Fprintf(&b, "%s_sum%s %s\n", fam.name, renderLabels(fam.labelNames, s.labels, "", ""), formatFloat(s.sum))
				fmt.Fprintf(&b, "%s_count%s %d\n", fam.name, renderLabels(fam.labelNames, s.labels, "", ""), s.count)
			default:
				fmt.Fprintf(&b, "%s%s %s\n", fam.name, renderLabels(fam.labelNames, s.labels, "", ""), formatFloat(s.value))
			}
		}
	}
	return b.String()
}

func renderLabels(names, values []string, extraName, extraValue string) string {
	pairs := make([]string, 0, len(names)+1)
	for i, n := range names {
		pairs = append(pairs, fmt.Sprintf(`%s="%s"`, n, escapeLabel(values[i])))
	}
	if extraName != "" {
		pairs = append(pairs, fmt.Sprintf(`%s="%s"`, extraName, escapeLabel(extraValue)))
	}
	if len(pairs) == 0 {
		return ""
	}
	return "{" + strings.Join(pairs, ",") + "}"
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func escapeHelp(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), "\n", " ")
}

func escapeLabel(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), `"`, `\"`)
}

func validMetricName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || r == ':' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func validLabelName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

// SeriesCount returns the number of distinct series across all families. It is
// used by tests and diagnostics to prove the cardinality bound holds.
func (r *Registry) SeriesCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, f := range r.families {
		total += len(f.series)
	}
	return total
}
