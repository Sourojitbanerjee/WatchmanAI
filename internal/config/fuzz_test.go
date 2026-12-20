// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// FuzzConfigLoad covers the configuration trust boundary: arbitrary YAML must
// never panic, must never be accepted with an invalid canonical hash, and the
// canonical hash must be deterministic for a given input.
func FuzzConfigLoad(f *testing.F) {
	f.Add([]byte("version: 1\n"))
	f.Add([]byte("version: 1\nmode: strict\nenforce: true\n"))
	f.Add([]byte("version: 1\nmode: balanced\nfetch_proxy:\n  listen: 127.0.0.1:8888\n"))
	f.Add([]byte("version: 1\nevidence:\n  enabled: true\n  storage_path: /tmp/ev\n"))
	f.Add([]byte("version: 1\nmetrics_listen: 0.0.0.0:9090\n"))
	f.Add([]byte("version: 1\nemit:\n  otlp:\n    enabled: true\n"))
	f.Add([]byte("version: [\n"))
	f.Add([]byte("---\nversion: 1\n---\nversion: 1\n"))
	f.Add([]byte("version: 1\nmode: &m strict\n"))
	f.Add([]byte("version: 1\nmode: strict\nmode: permissive\n"))
	f.Add([]byte("version: 1\nrequest_policy:\n  enabled: true\n  rules:\n    - name: r\n      action: block\n      route: {hosts: [example.com]}\n    - name: r2\n      action: allow\n      route: {hosts: [example.com]}\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Bound parser work: configuration files are small by contract.
		if len(data) > 64*1024 {
			t.Skip()
		}
		cfg, err := config.LoadBytes(data)
		if err != nil {
			return
		}
		if cfg == nil {
			t.Fatal("nil config without error")
		}
		first := cfg.CanonicalPolicyHash()
		second := cfg.CanonicalPolicyHash()
		if first == "" || first != second {
			t.Fatalf("non-deterministic canonical policy hash: %q vs %q", first, second)
		}
	})
}
