// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"net/url"
	"testing"
)

func TestValidateRedirectDestinationRejectsHTTPSDowngrade(t *testing.T) {
	t.Parallel()
	original, _ := url.Parse("https://api.example.com/start")
	next, _ := url.Parse("http://api.example.com/next")
	req := &http.Request{URL: next, Header: http.Header{"Authorization": []string{"Bearer secret"}}}
	via := []*http.Request{{URL: original}}
	if err := validateRedirectDestination(req, via); err == nil {
		t.Fatal("expected HTTPS to HTTP redirect downgrade to be rejected")
	}
	if req.Header.Get("Authorization") == "" {
		t.Fatal("rejected downgrade unexpectedly mutated request before validation")
	}
}

func TestValidateRedirectDestination(t *testing.T) {
	t.Parallel()
	original := &url.URL{Scheme: "https", Host: "api.example.com"}
	via := []*http.Request{{URL: original}}

	makeReq := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		r := &http.Request{URL: u, Header: http.Header{}}
		r.Header.Set("Authorization", "Bearer secret")
		r.Header.Set("Proxy-Authorization", "Basic secret")
		r.Header.Set("Cookie", "s=1")
		r.Header.Set("X-Trace", "keep")
		return r
	}

	for _, raw := range []string{"ftp://api.example.com/a", "file:///etc/passwd", "https://user:pass@api.example.com/a", "javascript:alert(1)"} {
		if err := validateRedirectDestination(makeReq(raw), via); err == nil {
			t.Fatalf("redirect %q unexpectedly accepted", raw)
		}
	}

	sameOrigin := makeReq("https://api.example.com:443/next")
	if err := validateRedirectDestination(sameOrigin, via); err != nil {
		t.Fatalf("same-origin redirect rejected: %v", err)
	}
	if sameOrigin.Header.Get("Authorization") == "" || sameOrigin.Header.Get("Cookie") == "" {
		t.Fatal("same-origin redirect must preserve credentials")
	}

	crossOrigin := makeReq("https://evil.example/next")
	if err := validateRedirectDestination(crossOrigin, via); err != nil {
		t.Fatalf("cross-origin redirect rejected: %v", err)
	}
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
		if crossOrigin.Header.Get(h) != "" {
			t.Fatalf("cross-origin redirect retained %s", h)
		}
	}
	if crossOrigin.Header.Get("X-Trace") != "keep" {
		t.Fatal("non-credential header unexpectedly removed")
	}
}
