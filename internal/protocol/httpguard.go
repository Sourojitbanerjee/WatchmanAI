// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package protocol implements strict HTTP/1.x and HTTP/2 semantic framing and
// header validation used at every Watchman mediation boundary. Its purpose is
// to guarantee that the interpretation Watchman inspects is the same
// interpretation it forwards: ambiguous Content-Length / Transfer-Encoding
// combinations, conflicting duplicate headers, unsupported protocol upgrades,
// oversized header blocks, and invalid header characters fail closed.
package protocol

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxHeaderBytes bounds the total encoded request/response header block
	// Watchman will inspect (1 MiB, matching net/http server defaults).
	MaxHeaderBytes = 1 << 20
	// MaxHeaderCount bounds the number of distinct header fields accepted.
	MaxHeaderCount = 256
)

var (
	// ErrAmbiguousFraming reports conflicting Content-Length / Transfer-Encoding metadata.
	ErrAmbiguousFraming = errors.New("protocol: ambiguous HTTP message framing")
	// ErrUnsupportedEncoding reports an unsupported or stacked Transfer-Encoding.
	ErrUnsupportedEncoding = errors.New("protocol: unsupported Transfer-Encoding")
	// ErrDuplicateHeader reports a repeated singleton or conflicting header field.
	ErrDuplicateHeader = errors.New("protocol: duplicate or conflicting header")
	// ErrUnsupportedUpgrade reports an unsupported or ambiguous protocol upgrade.
	ErrUnsupportedUpgrade = errors.New("protocol: unsupported or ambiguous protocol upgrade")
	// ErrHeaderValidation reports an invalid header name, value, or size.
	ErrHeaderValidation = errors.New("protocol: invalid HTTP header")
	// ErrHostMismatch reports a Host header that disagrees with the absolute request target.
	ErrHostMismatch = errors.New("protocol: Host header does not match request target authority")
)

var requestSingletonHeaders = map[string]struct{}{
	"content-length":      {},
	"content-type":        {},
	"content-encoding":    {},
	"transfer-encoding":   {},
	"expect":              {},
	"authorization":       {},
	"proxy-authorization": {},
	"host":                {},
	"upgrade":             {},
}

var responseSingletonHeaders = map[string]struct{}{
	"content-length":      {},
	"content-type":        {},
	"content-encoding":    {},
	"transfer-encoding":   {},
	"location":            {},
	"content-disposition": {},
	"content-range":       {},
	"www-authenticate":    {},
}

var h2ForbiddenHeaders = map[string]struct{}{
	"connection":        {},
	"proxy-connection":  {},
	"keep-alive":        {},
	"transfer-encoding": {},
	"upgrade":           {},
}

// ValidateRequest rejects malformed, oversized, ambiguous, or unsupported HTTP
// requests before Watchman makes any authorization, inspection, or forwarding
// decision. It is transport-semantic checking layered on top of Go's parser and
// is valid for both HTTP/1.x and HTTP/2 requests.
func ValidateRequest(r *http.Request) error {
	if r == nil {
		return fmt.Errorf("%w: nil request", ErrHeaderValidation)
	}
	if r.URL == nil {
		return fmt.Errorf("%w: nil request URL", ErrHeaderValidation)
	}
	isH2 := r.ProtoMajor >= 2
	if err := validateHeaderBlock(r.Header, requestSingletonHeaders, isH2); err != nil {
		return err
	}
	if err := validateHostHeader(r); err != nil {
		return err
	}
	if err := validateRequestBodyFraming(r, isH2); err != nil {
		return err
	}
	return validateUpgrade(r)
}

// ValidateResponse rejects malformed, oversized, ambiguous, or unsupported HTTP
// responses before Watchman relays any status, headers, or body downstream.
func ValidateResponse(resp *http.Response) error {
	if resp == nil {
		return fmt.Errorf("%w: nil response", ErrHeaderValidation)
	}
	isH2 := resp.ProtoMajor >= 2
	if err := validateHeaderBlock(resp.Header, responseSingletonHeaders, isH2); err != nil {
		return err
	}
	if err := validateResponseFraming(resp, isH2); err != nil {
		return err
	}
	return nil
}

func validateHostHeader(r *http.Request) error {
	if r.URL.User != nil {
		return fmt.Errorf("%w: userinfo is not permitted in the request target", ErrHeaderValidation)
	}
	// Go's server promotes a single Host line into r.Host and generally removes
	// it from Header. Direct handler calls (tests, embedded servers) can still
	// carry an explicit Host value; reject duplicates or any disagreement.
	hostVals := r.Header.Values("Host")
	for _, hv := range hostVals {
		if hv != "" && r.Host != "" && !strings.EqualFold(strings.TrimSpace(hv), strings.TrimSpace(r.Host)) {
			return fmt.Errorf("%w: header Host %q != request Host %q", ErrHostMismatch, hv, r.Host)
		}
	}
	if r.Method == http.MethodConnect {
		if r.ContentLength > 0 || len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0 {
			return fmt.Errorf("%w: CONNECT request must not carry a message body", ErrAmbiguousFraming)
		}
		if r.URL.IsAbs() || r.URL.Host == "" {
			// CONNECT authority-form is parsed into URL.Host by net/http.
			if r.Host == "" {
				return fmt.Errorf("%w: CONNECT request missing authority", ErrHeaderValidation)
			}
		}
		return nil
	}
	if r.URL.IsAbs() && r.URL.Host != "" {
		if r.Host == "" {
			return fmt.Errorf("%w: absolute-form request missing Host header", ErrHeaderValidation)
		}
		if !sameAuthority(r.URL.Host, r.Host, r.URL.Scheme) {
			return fmt.Errorf("%w: URL authority %q != Host %q", ErrHostMismatch, r.URL.Host, r.Host)
		}
	} else if r.ProtoMajor == 1 && r.ProtoMinor >= 1 && r.Host == "" && r.Method != http.MethodConnect {
		// HTTP/1.1 requires exactly one Host header.
		if !strings.EqualFold(r.Proto, "HTTP/1.0") {
			return fmt.Errorf("%w: HTTP/1.1 request missing Host header", ErrHeaderValidation)
		}
	}
	return nil
}

func sameAuthority(urlAuthority, hostHeader, scheme string) bool {
	a := strings.ToLower(strings.TrimSpace(urlAuthority))
	b := strings.ToLower(strings.TrimSpace(hostHeader))
	if a == b {
		return true
	}
	// Allow Host to omit the default port for the scheme.
	ua, ub := strings.TrimSuffix(a, "."), strings.TrimSuffix(b, ".")
	if ua == ub {
		return true
	}
	ah, ap := splitAuthority(ua)
	bh, bp := splitAuthority(ub)
	if ah != bh {
		return false
	}
	defaultPort := ""
	switch strings.ToLower(scheme) {
	case "http", "ws":
		defaultPort = "80"
	case "https", "wss":
		defaultPort = "443"
	}
	if defaultPort == "" {
		return false
	}
	if ap == "" {
		ap = defaultPort
	}
	if bp == "" {
		bp = defaultPort
	}
	return ap == bp
}

func splitAuthority(authority string) (host, port string) {
	if strings.HasPrefix(authority, "[") {
		if i := strings.LastIndex(authority, "]"); i >= 0 {
			host = authority[:i+1]
			rest := authority[i+1:]
			if strings.HasPrefix(rest, ":") {
				port = rest[1:]
			}
			return host, port
		}
		return authority, ""
	}
	if i := strings.LastIndex(authority, ":"); i >= 0 && strings.Count(authority, ":") == 1 {
		return authority[:i], authority[i+1:]
	}
	return authority, ""
}

func validateRequestBodyFraming(r *http.Request, isH2 bool) error {
	clVals := r.Header.Values("Content-Length")
	teVals := r.Header.Values("Transfer-Encoding")
	te := r.TransferEncoding

	if isH2 {
		if len(teVals) > 0 || len(te) > 0 {
			return fmt.Errorf("%w: HTTP/2 forbids Transfer-Encoding", ErrAmbiguousFraming)
		}
		if len(clVals) > 1 {
			return fmt.Errorf("%w: duplicate Content-Length", ErrDuplicateHeader)
		}
		if len(clVals) == 1 {
			cl, err := parseContentLength(clVals[0])
			if err != nil {
				return err
			}
			if r.ContentLength >= 0 && r.ContentLength != cl {
				return fmt.Errorf("%w: Content-Length header %d disagrees with parsed length %d", ErrAmbiguousFraming, cl, r.ContentLength)
			}
		}
		return nil
	}

	hasCL := len(clVals) > 0
	hasTE := len(teVals) > 0 || len(te) > 0
	if hasCL && hasTE {
		return fmt.Errorf("%w: both Content-Length and Transfer-Encoding present", ErrAmbiguousFraming)
	}

	if hasCL {
		if len(clVals) > 1 {
			return fmt.Errorf("%w: duplicate Content-Length", ErrDuplicateHeader)
		}
		cl, err := parseContentLength(clVals[0])
		if err != nil {
			return err
		}
		if r.ContentLength >= 0 && r.ContentLength != cl {
			return fmt.Errorf("%w: Content-Length header %d disagrees with parsed length %d", ErrAmbiguousFraming, cl, r.ContentLength)
		}
		if r.ContentLength == -1 && cl >= 0 {
			return fmt.Errorf("%w: Content-Length header present on unknown-length body", ErrAmbiguousFraming)
		}
	}

	if hasTE {
		codings := make([]string, 0, len(teVals)+len(te))
		if len(teVals) > 1 {
			return fmt.Errorf("%w: duplicate Transfer-Encoding header", ErrDuplicateHeader)
		}
		for _, v := range teVals {
			codings = append(codings, splitTokens(v)...)
		}
		for _, v := range te {
			codings = append(codings, strings.ToLower(strings.TrimSpace(v)))
		}
		if len(codings) != 1 || codings[0] != "chunked" {
			return fmt.Errorf("%w: Transfer-Encoding %q", ErrUnsupportedEncoding, strings.Join(codings, ", "))
		}
		if r.ContentLength >= 0 && len(te) > 0 {
			return fmt.Errorf("%w: chunked body with non-negative ContentLength %d", ErrAmbiguousFraming, r.ContentLength)
		}
	}
	return nil
}

func validateResponseFraming(resp *http.Response, isH2 bool) error {
	clVals := resp.Header.Values("Content-Length")
	teVals := resp.Header.Values("Transfer-Encoding")
	te := resp.TransferEncoding

	status := resp.StatusCode
	noBodyStatus := (status >= 100 && status < 200) || status == http.StatusNoContent || status == http.StatusNotModified

	if isH2 && (len(teVals) > 0 || len(te) > 0) {
		return fmt.Errorf("%w: HTTP/2 forbids Transfer-Encoding", ErrAmbiguousFraming)
	}
	if len(clVals) > 0 && (len(teVals) > 0 || len(te) > 0) {
		return fmt.Errorf("%w: response has both Content-Length and Transfer-Encoding", ErrAmbiguousFraming)
	}
	if len(clVals) > 1 {
		return fmt.Errorf("%w: duplicate response Content-Length", ErrDuplicateHeader)
	}
	if len(clVals) == 1 {
		cl, err := parseContentLength(clVals[0])
		if err != nil {
			return err
		}
		if resp.ContentLength >= 0 && resp.ContentLength != cl {
			return fmt.Errorf("%w: response Content-Length %d disagrees with parsed length %d", ErrAmbiguousFraming, cl, resp.ContentLength)
		}
		if status == http.StatusNoContent && cl > 0 {
			return fmt.Errorf("%w: 204 response must not declare a body", ErrAmbiguousFraming)
		}
	}
	if len(teVals) > 0 || len(te) > 0 {
		if len(teVals) > 1 {
			return fmt.Errorf("%w: duplicate response Transfer-Encoding", ErrDuplicateHeader)
		}
		codings := make([]string, 0, len(teVals)+len(te))
		for _, v := range teVals {
			codings = append(codings, splitTokens(v)...)
		}
		for _, v := range te {
			codings = append(codings, strings.ToLower(strings.TrimSpace(v)))
		}
		if len(codings) != 1 || codings[0] != "chunked" {
			return fmt.Errorf("%w: response Transfer-Encoding %q", ErrUnsupportedEncoding, strings.Join(codings, ", "))
		}
		if noBodyStatus {
			return fmt.Errorf("%w: body-framed response on no-body status %d", ErrAmbiguousFraming, status)
		}
		if resp.ContentLength >= 0 {
			return fmt.Errorf("%w: chunked response with non-negative ContentLength %d", ErrAmbiguousFraming, resp.ContentLength)
		}
	}
	return nil
}

func validateUpgrade(r *http.Request) error {
	upgradeVals := r.Header.Values("Upgrade")
	connTokens := connectionTokens(r.Header)
	hasUpgradeToken := containsToken(connTokens, "upgrade")

	if len(upgradeVals) == 0 {
		if hasUpgradeToken && r.Method != http.MethodConnect {
			return fmt.Errorf("%w: Connection: upgrade without Upgrade header", ErrUnsupportedUpgrade)
		}
		return nil
	}
	if len(upgradeVals) != 1 {
		return fmt.Errorf("%w: multiple Upgrade headers", ErrUnsupportedUpgrade)
	}
	upgrade := strings.ToLower(strings.TrimSpace(upgradeVals[0]))
	if upgrade != "websocket" {
		return fmt.Errorf("%w: %q", ErrUnsupportedUpgrade, upgrade)
	}
	if r.Method != http.MethodGet {
		return fmt.Errorf("%w: WebSocket handshake requires GET", ErrUnsupportedUpgrade)
	}
	if !hasUpgradeToken {
		return fmt.Errorf("%w: WebSocket handshake missing Connection: upgrade", ErrUnsupportedUpgrade)
	}
	versions := r.Header.Values("Sec-WebSocket-Version")
	if len(versions) != 1 || strings.TrimSpace(versions[0]) != "13" {
		return fmt.Errorf("%w: unsupported or ambiguous Sec-WebSocket-Version", ErrUnsupportedUpgrade)
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	if len(keys) != 1 {
		return fmt.Errorf("%w: missing or duplicate Sec-WebSocket-Key", ErrUnsupportedUpgrade)
	}
	key := strings.TrimSpace(keys[0])
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 16 {
		return fmt.Errorf("%w: invalid Sec-WebSocket-Key", ErrUnsupportedUpgrade)
	}
	if ext := r.Header.Values("Sec-WebSocket-Extensions"); len(ext) > 1 {
		return fmt.Errorf("%w: duplicate Sec-WebSocket-Extensions", ErrDuplicateHeader)
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0 {
		return fmt.Errorf("%w: WebSocket handshake must not carry a body", ErrAmbiguousFraming)
	}
	return nil
}

func validateHeaderBlock(h http.Header, singletons map[string]struct{}, isH2 bool) error {
	if len(h) > MaxHeaderCount {
		return fmt.Errorf("%w: header count %d exceeds %d", ErrHeaderValidation, len(h), MaxHeaderCount)
	}
	total := 0
	valueCount := 0
	for name, values := range h {
		if !validHeaderName(name) {
			return fmt.Errorf("%w: invalid header name %q", ErrHeaderValidation, name)
		}
		lname := strings.ToLower(name)
		if isH2 {
			if _, forbidden := h2ForbiddenHeaders[lname]; forbidden {
				return fmt.Errorf("%w: connection-specific header %q in HTTP/2", ErrHeaderValidation, name)
			}
			if lname == "te" {
				for _, v := range values {
					if strings.ToLower(strings.TrimSpace(v)) != "trailers" {
						return fmt.Errorf("%w: invalid HTTP/2 TE header value %q", ErrHeaderValidation, v)
					}
				}
			}
		}
		if _, singleton := singletons[lname]; singleton && len(values) > 1 {
			return fmt.Errorf("%w: %s", ErrDuplicateHeader, name)
		}
		if len(values) > MaxHeaderCount {
			return fmt.Errorf("%w: too many values for %q", ErrHeaderValidation, name)
		}
		total += len(name) + 4 // "name: " overhead approximation
		valueCount += len(values)
		if valueCount > MaxHeaderCount*4 {
			return fmt.Errorf("%w: total header values exceed bound", ErrHeaderValidation)
		}
		for _, v := range values {
			total += len(v) + 2
			if total > MaxHeaderBytes {
				return fmt.Errorf("%w: header block exceeds %d bytes", ErrHeaderValidation, MaxHeaderBytes)
			}
			if !validHeaderValue(v) {
				return fmt.Errorf("%w: invalid value for %q", ErrHeaderValidation, name)
			}
		}
	}
	return nil
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func validHeaderValue(v string) bool {
	if !utf8.ValidString(v) {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\r' || c == '\n' || c == 0 || c == 0x7f {
			return false
		}
		if c < 0x20 && c != '\t' {
			return false
		}
	}
	return true
}

func parseContentLength(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%w: empty Content-Length", ErrAmbiguousFraming)
	}
	if strings.ContainsAny(s, ",+ \t") {
		return 0, fmt.Errorf("%w: invalid Content-Length %q", ErrAmbiguousFraming, raw)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%w: invalid Content-Length %q", ErrAmbiguousFraming, raw)
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w: Content-Length overflow or negative %q", ErrAmbiguousFraming, raw)
	}
	return n, nil
}

func splitTokens(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.ToLower(strings.TrimSpace(p))
		if t == "" {
			continue
		}
		out = append(out, t)
	}
	return out
}

func connectionTokens(h http.Header) []string {
	var out []string
	for _, v := range h.Values("Connection") {
		out = append(out, splitTokens(v)...)
	}
	return out
}

func containsToken(tokens []string, want string) bool {
	for _, t := range tokens {
		if t == want {
			return true
		}
	}
	return false
}
