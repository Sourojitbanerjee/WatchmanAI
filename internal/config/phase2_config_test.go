// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"regexp"
	"strings"
	"testing"
)

func TestDefaultAndCorePatternsCompile(t *testing.T) {
	t.Parallel()

	dlpDefs := DefaultDLPPatterns()
	if len(dlpDefs) < 50 {
		t.Fatalf("DefaultDLPPatterns len = %d, want comprehensive built-in registry (>= 50)", len(dlpDefs))
	}
	for _, p := range dlpDefs {
		if !p.Compiled {
			t.Fatalf("default DLP pattern %q missing Compiled=true", p.Name)
		}
		if _, err := regexp.Compile(p.Regex); err != nil {
			t.Fatalf("default DLP pattern %q invalid regex: %v", p.Name, err)
		}
	}

	coreDLP := CoreDLPPatterns()
	if len(coreDLP) == 0 {
		t.Fatal("CoreDLPPatterns returned empty slice")
	}
	for _, p := range coreDLP {
		if !IsCoreDLPPatternName(p.Name) {
			t.Fatalf("IsCoreDLPPatternName(%q) = false, want true", p.Name)
		}
		if _, err := regexp.Compile(p.Regex); err != nil {
			t.Fatalf("core DLP pattern %q invalid regex: %v", p.Name, err)
		}
	}

	respDefs := DefaultResponsePatterns()
	coreResp := CoreResponsePatterns()
	if len(respDefs) < 10 || len(coreResp) < 8 {
		t.Fatalf("response patterns unexpected counts: default=%d core=%d", len(respDefs), len(coreResp))
	}
	for _, p := range append(respDefs, coreResp...) {
		if _, err := regexp.Compile(p.Regex); err != nil {
			t.Fatalf("response pattern %q invalid regex: %v", p.Name, err)
		}
	}
}

func TestSSRFIPAllowlistValidation(t *testing.T) {
	t.Parallel()

	for _, allowed := range [][]string{
		{"127.0.0.1/32"},
		{"10.0.0.0/8"},
		{"fd12:3456::/32"},
	} {
		cfg := Defaults()
		cfg.SSRF.IPAllowlist = allowed
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid SSRF allowlist %v, got %v", allowed, err)
		}
	}

	rejectCases := []struct {
		cidr    string
		wantSub string
	}{
		{"not-a-cidr", "invalid CIDR"},
		{"0.0.0.0/0", "catch-all"},
		{"::/0", "catch-all"},
		{"10.0.0.5/24", "host bits"},
		{"169.254.169.254/32", "non-overridable"},
		{"169.254.0.0/16", "non-overridable"},
		{"168.63.129.16/32", "non-overridable"},
		{"100.100.100.200/32", "non-overridable"},
		{"fd00:ec2::254/128", "non-overridable"},
		{"fe80::/10", "non-overridable"},
		{"224.0.0.0/4", "non-overridable"},
		{"ff00::/8", "non-overridable"},
		{"0.0.0.0/32", "non-overridable"},
		{"::/128", "non-overridable"},
		{"::ffff:169.254.169.254/128", "non-overridable"},
	}
	for _, tc := range rejectCases {
		cfg := Defaults()
		cfg.SSRF.IPAllowlist = []string{tc.cidr}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Fatalf("SSRF.IPAllowlist %q: err = %v, want substring %q", tc.cidr, err, tc.wantSub)
		}
	}
}

func TestDNSOverridesAndCanaryValidation(t *testing.T) {
	t.Parallel()

	cfg := Defaults()
	cfg.DNS.HostOverrides = map[string][]string{"fixture.local": {"127.0.0.1", "::1"}}
	cfg.CanaryTokens = CanaryTokens{
		Enabled: true,
		Tokens: []CanaryToken{
			{Name: "honey_key", Value: "watchman-canary-secret-1234", EnvVar: "WATCHMAN_CANARY_1"},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid DNS override + canary failed validation: %v", err)
	}

	// Duplicate normalized host overrides
	dup := Defaults()
	dup.DNS.HostOverrides = map[string][]string{
		"api.local":  {"10.0.0.1"},
		"API.local.": {"10.0.0.2"},
	}
	if err := dup.Validate(); err == nil {
		t.Fatal("expected duplicate normalized host_overrides error")
	}

	// IP literal in host_overrides
	ipKey := Defaults()
	ipKey.DNS.HostOverrides = map[string][]string{"127.0.0.1": {"127.0.0.2"}}
	if err := ipKey.Validate(); err == nil {
		t.Fatal("expected IP-literal host_overrides rejection")
	}

	// Short canary value & duplicate canary value (error must not expose secret value)
	badCanary := Defaults()
	badCanary.CanaryTokens = CanaryTokens{
		Enabled: true,
		Tokens:  []CanaryToken{{Name: "short", Value: "1234567"}},
	}
	if err := badCanary.Validate(); err == nil {
		t.Fatal("expected short canary error")
	}
	dupCanary := Defaults()
	dupCanary.CanaryTokens = CanaryTokens{
		Enabled: true,
		Tokens: []CanaryToken{
			{Name: "one", Value: "secret-canary-alpha"},
			{Name: "two", Value: "secret-canary-alpha"},
		},
	}
	err := dupCanary.Validate()
	if err == nil {
		t.Fatal("expected duplicate canary value error")
	}
	if strings.Contains(err.Error(), "secret-canary-alpha") {
		t.Fatalf("duplicate canary error leaked token value: %v", err)
	}
}
