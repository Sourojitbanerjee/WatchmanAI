// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"net/url"
	"testing"
)

func FuzzRedirectDestinationValidation(f *testing.F) {
	f.Add("https://api.example.com/a", "http://api.example.com/a")
	f.Add("https://api.example.com/a", "ftp://evil.example/x")
	f.Add("https://api.example.com/a", "https://user:pass@evil.example/")
	f.Add("https://api.example.com/a", "https://api.example.com:8443/a")
	f.Fuzz(func(t *testing.T, original, redirect string) {
		origURL, err := url.Parse(original)
		if err != nil || origURL.Scheme == "" || origURL.Host == "" {
			return
		}
		nextURL, err := url.Parse(redirect)
		if err != nil {
			return
		}
		via := []*http.Request{{URL: origURL}}
		next := &http.Request{URL: nextURL, Header: http.Header{}}
		next.Header.Set("Authorization", "Bearer token")
		next.Header.Set("Cookie", "s=1")
		err = validateRedirectDestination(next, via)
		if err != nil {
			return
		}
		if nextURL.User != nil {
			t.Fatal("redirect with userinfo was accepted")
		}
		s := nextURL.Scheme
		if s != "http" && s != "https" {
			t.Fatalf("redirect scheme %q was accepted", s)
		}
		if !sameRedirectOrigin(origURL, nextURL) && (next.Header.Get("Authorization") != "" || next.Header.Get("Cookie") != "") {
			t.Fatal("cross-origin redirect retained credentials")
		}
	})
}
