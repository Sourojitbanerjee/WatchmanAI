// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestPhase93MalformedConfigAndPolicyInputs(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"unknown field":          "unknown_field_xyz: true\n",
		"duplicate key":          "mode: enforce\nmode: permissive\n",
		"yaml anchor alias":      "mode: &m enforce\ndefaults: *m\n",
		"multiple documents":     "mode: enforce\n---\nmode: permissive\n",
		"non-finite number":      "rate_limit:\n  requests_per_second: .nan\n",
		"negative rate limit":    "rate_limit:\n  requests_per_second: -1\n",
		"invalid cidr":           "ssrf:\n  ip_allowlist: [\"10.0.0.0/99\"]\n",
		"invalid failure policy": "evidence:\n  default_failure_policy: open_sesame\n",
		"negative approval ttl":  "approvals:\n  ttl_seconds: -5\n",
		"invalid response regex": "response_scanning:\n  patterns:\n    - name: bad\n      regex: \"([\"\n",
		"invalid tool regex":     "mcp_tool_scanning:\n  extra_poison_rules:\n    - name: bad\n      regex: \"(?P<\"\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := config.LoadBytes([]byte(raw)); err == nil {
				t.Fatalf("malformed config %q was accepted", name)
			}
		})
	}
}

func TestPhase93ConfigSymlinkRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink permissions vary on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "real.yaml")
	data, err := os.ReadFile("../../deploy/docker/watchman.yaml.example")
	if err == nil {
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(target, []byte("mode: enforce\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := config.Load(link); err == nil {
		t.Fatalf("config symlink %q was accepted", link)
	}
}
