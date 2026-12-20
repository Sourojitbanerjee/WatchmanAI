// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"bufio"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func mustURL(p string) *url.URL {
	u, err := url.Parse(p)
	if err != nil {
		panic(err)
	}
	return u
}

func baseReq(method, target string) *http.Request {
	u := mustURL(target)
	return &http.Request{
		Method:     method,
		Host:       u.Host,
		URL:        u,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
	}
}

func TestValidateRequestRejectsAmbiguousFraming(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"POST http://up.example/a HTTP/1.1\r\nHost: up.example\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
		"POST http://up.example/a HTTP/1.1\r\nHost: up.example\r\nTransfer-Encoding: gzip\r\n\r\n",
		"POST http://up.example/a HTTP/1.1\r\nHost: up.example\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
		"POST http://up.example/a HTTP/1.1\r\nHost: up.example\r\nContent-Length: 5, 5\r\n\r\nhello",
	} {
		if _, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw))); err == nil {
			t.Fatalf("ambiguous raw request unexpectedly parsed: %q", raw)
		}
	}

	cases := []struct {
		name string
		req  *http.Request
		want error
	}{
		{
			name: "content-length and transfer-encoding",
			req: func() *http.Request {
				r := baseReq(http.MethodPost, "http://up.example/a")
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
				r.Header.Set("Content-Length", "5")
				return r
			}(),
			want: ErrAmbiguousFraming,
		},
		{
			name: "unsupported transfer-encoding",
			req: func() *http.Request {
				r := baseReq(http.MethodPost, "http://up.example/a")
				r.ContentLength = -1
				r.TransferEncoding = []string{"gzip"}
				return r
			}(),
			want: ErrUnsupportedEncoding,
		},
		{
			name: "stacked transfer-encoding header",
			req: func() *http.Request {
				r := baseReq(http.MethodPost, "http://up.example/a")
				r.Header.Set("Transfer-Encoding", "chunked, chunked")
				return r
			}(),
			want: ErrUnsupportedEncoding,
		},
		{
			name: "duplicate content-length header",
			req: func() *http.Request {
				r := baseReq(http.MethodPost, "http://up.example/a")
				r.ContentLength = 5
				r.Header.Add("Content-Length", "5")
				r.Header.Add("Content-Length", "5")
				return r
			}(),
			want: ErrDuplicateHeader,
		},
		{
			name: "content-length header disagrees with parsed length",
			req: func() *http.Request {
				r := baseReq(http.MethodPost, "http://up.example/a")
				r.ContentLength = 7
				r.Header.Set("Content-Length", "5")
				return r
			}(),
			want: ErrAmbiguousFraming,
		},
		{
			name: "duplicate content-type",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Header.Add("Content-Type", "text/plain")
				r.Header.Add("Content-Type", "application/json")
				return r
			}(),
			want: ErrDuplicateHeader,
		},
		{
			name: "host mismatch with absolute target",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Host = "other.example"
				return r
			}(),
			want: ErrHostMismatch,
		},
		{
			name: "userinfo in request target",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://user:pass@up.example/a")
				r.Host = "up.example"
				return r
			}(),
			want: ErrHeaderValidation,
		},
		{
			name: "unsupported upgrade",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "h2c")
				return r
			}(),
			want: ErrUnsupportedUpgrade,
		},
		{
			name: "ambiguous upgrade list",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket, h2c")
				r.Header.Set("Sec-WebSocket-Version", "13")
				r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
				return r
			}(),
			want: ErrUnsupportedUpgrade,
		},
		{
			name: "websocket missing key",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
				r.Header.Set("Sec-WebSocket-Version", "13")
				return r
			}(),
			want: ErrUnsupportedUpgrade,
		},
		{
			name: "websocket with body framing",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
				r.Header.Set("Sec-WebSocket-Version", "13")
				r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
				r.ContentLength = 5
				return r
			}(),
			want: ErrAmbiguousFraming,
		},
		{
			name: "connection upgrade without upgrade header",
			req: func() *http.Request {
				r := baseReq(http.MethodGet, "http://up.example/a")
				r.Header.Set("Connection", "upgrade")
				return r
			}(),
			want: ErrUnsupportedUpgrade,
		},
		{
			name: "connect request with body",
			req: func() *http.Request {
				r := baseReq(http.MethodConnect, "http://up.example:443/")
				r.Host = "up.example:443"
				r.ContentLength = 5
				return r
			}(),
			want: ErrAmbiguousFraming,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateRequest(tc.req)
			if err == nil {
				t.Fatalf("expected error %v, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want.Error()) {
				t.Fatalf("ValidateRequest error = %v, want %v", err, tc.want)
			}
		})
	}

	for _, bad := range []string{"a\x00b", "a\r\nb", "a\x7fb", "\xff\xfe"} {
		req := baseReq(http.MethodGet, "http://up.example/a")
		req.Header["X-Test"] = []string{bad}
		if err := ValidateRequest(req); err == nil {
			t.Fatalf("expected invalid header value rejection for %q", bad)
		}
	}
}

func TestValidateRequestAcceptsValidRequestsAndUpgrade(t *testing.T) {
	t.Parallel()

	valid := []string{
		"GET http://up.example/a HTTP/1.1\r\nHost: up.example\r\n\r\n",
		"POST http://up.example:80/a HTTP/1.1\r\nHost: up.example\r\nContent-Length: 5\r\n\r\nhello",
		"POST http://up.example/a HTTP/1.1\r\nHost: up.example\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		"GET http://up.example/a HTTP/1.1\r\nHost: up.example\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
		"CONNECT up.example:443 HTTP/1.1\r\nHost: up.example:443\r\n\r\n",
	}
	for _, raw := range valid {
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Fatalf("ReadRequest(%q): %v", raw, err)
		}
		if err := ValidateRequest(req); err != nil {
			t.Fatalf("valid request rejected: %v (%q)", err, raw)
		}
	}
	// Go's ReadRequest removes CL when TE is chunked; the real server keeps it.
	r := baseReq(http.MethodPost, "http://up.example/a")
	r.ContentLength = -1
	r.TransferEncoding = []string{"chunked"}
	if err := ValidateRequest(r); err != nil {
		t.Fatalf("valid chunked request rejected: %v", err)
	}
}

func TestValidateResponseRejectsSmugglingFraming(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
	} {
		if _, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil); err == nil {
			t.Fatalf("malformed raw response unexpectedly parsed: %q", raw)
		}
	}

	cases := []*http.Response{
		func() *http.Response {
			r := &http.Response{StatusCode: 200, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header), ContentLength: -1}
			r.Header.Set("Content-Length", "5")
			r.TransferEncoding = []string{"chunked"}
			return r
		}(),
		func() *http.Response {
			r := &http.Response{StatusCode: 200, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header), ContentLength: -1}
			r.TransferEncoding = []string{"gzip"}
			return r
		}(),
		func() *http.Response {
			r := &http.Response{StatusCode: 302, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header), ContentLength: 0}
			r.Header.Add("Location", "http://a.example/")
			r.Header.Add("Location", "http://b.example/")
			return r
		}(),
		func() *http.Response {
			r := &http.Response{StatusCode: 200, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header), ContentLength: 0}
			r.Header.Add("Content-Type", "text/plain")
			r.Header.Add("Content-Type", "text/event-stream")
			return r
		}(),
		func() *http.Response {
			r := &http.Response{StatusCode: 204, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header), ContentLength: 5}
			r.Header.Set("Content-Length", "5")
			return r
		}(),
	}
	for i, resp := range cases {
		if err := ValidateResponse(resp); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
}

func TestValidateHeaderBounds(t *testing.T) {
	t.Parallel()

	big := baseReq(http.MethodGet, "http://up.example/a")
	big.Header.Set("X-Big", strings.Repeat("a", MaxHeaderBytes))
	if err := ValidateRequest(big); err == nil {
		t.Fatal("expected oversized header block rejection")
	}
	many := baseReq(http.MethodGet, "http://up.example/a")
	for i := 0; i < MaxHeaderCount+1; i++ {
		many.Header[headerName(i)] = []string{"v"}
	}
	if err := ValidateRequest(many); err == nil {
		t.Fatal("expected header count rejection")
	}
}

func TestValidateResponseAcceptsValidResponses(t *testing.T) {
	t.Parallel()
	raws := []string{
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"HTTP/1.1 302 Found\r\nLocation: http://up.example/next\r\nContent-Length: 0\r\n\r\n",
	}
	for _, raw := range raws {
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		if err := ValidateResponse(resp); err != nil {
			t.Fatalf("valid response rejected: %v (%q)", err, raw)
		}
	}
}

func headerName(i int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz"
	var b strings.Builder
	b.WriteString("X-H-")
	for n := i; ; n /= 26 {
		b.WriteByte(alphabet[n%26])
		if n < 26 {
			break
		}
	}
	return b.String()
}

func FuzzValidateRequestSemantics(f *testing.F) {
	f.Add("GET http://up.example/a HTTP/1.1\r\nHost: up.example\r\n\r\n")
	f.Add("POST http://up.example/a HTTP/1.1\r\nHost: up.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	f.Add("GET http://up.example/a HTTP/1.1\r\nHost: up.example\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			raw = raw[:8192]
		}
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			return
		}
		if ValidateRequest(req) != nil {
			return
		}
		cl := req.Header.Values("Content-Length")
		te := req.Header.Values("Transfer-Encoding")
		if len(cl) > 0 && (len(te) > 0 || len(req.TransferEncoding) > 0) {
			t.Fatalf("accepted ambiguous CL+TE request: %q", raw)
		}
	})
}

func FuzzValidateResponseSemantics(f *testing.F) {
	f.Add("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	f.Add("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			raw = raw[:8192]
		}
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
		if err != nil {
			return
		}
		if ValidateResponse(resp) != nil {
			return
		}
		cl := resp.Header.Values("Content-Length")
		te := resp.Header.Values("Transfer-Encoding")
		if len(cl) > 0 && (len(te) > 0 || len(resp.TransferEncoding) > 0) {
			t.Fatalf("accepted ambiguous response CL+TE: %q", raw)
		}
	})
}
