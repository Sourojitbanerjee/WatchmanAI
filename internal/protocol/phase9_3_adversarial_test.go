// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestPhase93HTTPFramingAndHeaderBoundaries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		req  func() *http.Request
	}{
		{
			name: "absolute authority mismatches Host",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Host = "evil.example"
				return r
			},
		},
		{
			name: "duplicate conflicting Host",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Header.Add("Host", "up.example")
				r.Header.Add("Host", "evil.example")
				return r
			},
		},
		{
			name: "CONNECT with body",
			req: func() *http.Request {
				r := baseReq(http.MethodConnect, "http://up.example:443")
				r.Host = "up.example:443"
				r.ContentLength = 3
				r.Header.Set("Content-Length", "3")
				return r
			},
		},
		{
			name: "HTTP/2 connection header",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Proto = "HTTP/2.0"
				r.ProtoMajor, r.ProtoMinor = 2, 0
				r.Header.Set("Connection", "keep-alive")
				return r
			},
		},
		{
			name: "header count over limit",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				for i := range 300 {
					r.Header.Set("X-Fuzz-"+strconv.Itoa(i), "v")
				}
				return r
			},
		},
		{
			name: "invalid header name",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Header["Bad Header"] = []string{"v"}
				return r
			},
		},
		{
			name: "request smuggling CL TE",
			req: func() *http.Request {
				r := baseReq(http.MethodPost, "http://up.example/a")
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
				r.Header.Set("Content-Length", "6")
				return r
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateRequest(tc.req()); err == nil {
				t.Fatalf("malformed request %q was accepted", tc.name)
			}
		})
	}

	// Control: a normal singleton-header request remains valid.
	u, _ := url.Parse("http://up.example/a")
	r := &http.Request{Method: http.MethodGet, Host: u.Host, URL: u, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"User-Agent": []string{"test"}}}
	if err := ValidateRequest(r); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}

	// Oversized header value must be rejected rather than copied downstream.
	huge := baseReq(http.MethodGet, "http://up.example/a")
	huge.Header.Set("X-Huge", strings.Repeat("a", 2<<20))
	if err := ValidateRequest(huge); err == nil {
		t.Fatal("oversized header value accepted")
	}
}
