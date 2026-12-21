// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import "testing"

// TestPhase92MCPListenerExposureValidation is the regression test for F-01.
func TestPhase92MCPListenerExposureValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		listen    string
		authFile  string
		wantError bool
	}{
		{name: "loopback without token", listen: "127.0.0.1:8889", wantError: false},
		{name: "localhost without token", listen: "localhost:8889", wantError: false},
		{name: "ipv6 loopback without token", listen: "[::1]:8889", wantError: false},
		{name: "wildcard without token", listen: "0.0.0.0:8889", wantError: true},
		{name: "empty host without token", listen: ":8889", wantError: true},
		{name: "non-loopback without token", listen: "192.0.2.10:8889", wantError: true},
		{name: "wildcard with token", listen: "0.0.0.0:8889", authFile: "/tmp/token", wantError: false},
		{name: "non-loopback with token", listen: "192.0.2.10:8889", authFile: "/tmp/token", wantError: false},
		{name: "malformed address", listen: "missing-port", wantError: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMCPListenerExposure(tc.listen, tc.authFile)
			if (err != nil) != tc.wantError {
				t.Fatalf("validateMCPListenerExposure(%q, %q) err=%v, wantError=%v", tc.listen, tc.authFile, err, tc.wantError)
			}
		})
	}
}

func TestPhase92MCPListenerAllowedHosts(t *testing.T) {
	t.Parallel()

	got := mcpListenerAllowedHosts("127.0.0.1:8889", []string{"mcp.internal"})
	want := map[string]bool{"mcp.internal": true, "127.0.0.1": true}
	if len(got) != len(want) {
		t.Fatalf("allowed hosts = %v, want %v", got, want)
	}
	for _, h := range got {
		if !want[h] {
			t.Fatalf("unexpected allowed host %q in %v", h, got)
		}
	}
	wildcard := mcpListenerAllowedHosts("0.0.0.0:8889", nil)
	if len(wildcard) != 0 {
		t.Fatalf("wildcard bind must not add a host, got %v", wildcard)
	}
}
