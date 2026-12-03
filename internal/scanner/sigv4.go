// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	sigV4AlgorithmValue           = "AWS4-HMAC-SHA256"
	sigV4AccessKeyLength          = 20
	sigV4LongExpiryThreshold      = 86400
	sigV4MaxExpirySeconds         = 604800
	WarnPatternSigV4LongExpiry    = "SigV4 Long Expiry"
	sigV4AccessKeyPlaceholderRune = 'a'
	sigV4CredentialTerminator     = "aws4_request"
	sigV4MaxScopeComponentLen     = 64
)

var sigV4CredentialQueryKey = "X-Amz-" + "Credential"

var (
	sigV4AccessKeyAnchored  = regexp.MustCompile(`^(AKIA|A3T[A-Z0-9]|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}$`)
	sigV4DateValueRe        = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)
	sigV4SignatureRe        = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	sigV4SignedHeaderNameRe = regexp.MustCompile(`^[a-z0-9-]+$`)
	sigV4ScopeComponentRe   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	sigV4AmazonHostSuffixes = []string{".amazonaws.com", ".amazonaws.com.cn"}
)

type sigV4Detection struct {
	Valid   bool
	KeyID   string
	Expires int
}

func detectValidSigV4(parsed *url.URL) sigV4Detection {
	if parsed == nil || !isAWSEndpointHost(parsed.Hostname()) {
		return sigV4Detection{}
	}
	params, ok := extractSigV4FieldsLiteralKeyed(parsed.RawQuery)
	if !ok {
		return sigV4Detection{}
	}
	if params["X-Amz-Algorithm"] != sigV4AlgorithmValue {
		return sigV4Detection{}
	}
	date := params["X-Amz-Date"]
	if !sigV4DateValueRe.MatchString(date) {
		return sigV4Detection{}
	}
	if !sigV4SignatureRe.MatchString(params["X-Amz-Signature"]) {
		return sigV4Detection{}
	}
	if !validSigV4SignedHeaders(params["X-Amz-SignedHeaders"]) {
		return sigV4Detection{}
	}
	keyID, credDate, ok := parseSigV4Credential(params["X-Amz-Credential"])
	if !ok || credDate != date[:8] {
		return sigV4Detection{}
	}
	expRaw := params["X-Amz-Expires"]
	if expRaw == "" {
		return sigV4Detection{}
	}
	expires, err := strconv.Atoi(expRaw)
	if err != nil || expires <= 0 || expires > sigV4MaxExpirySeconds {
		return sigV4Detection{}
	}
	return sigV4Detection{Valid: true, KeyID: keyID, Expires: expires}
}

func isSigV4Scope(scope string) bool {
	parts := strings.Split(scope, "/")
	if len(parts) != 4 || parts[3] != sigV4CredentialTerminator || len(parts[0]) != 8 {
		return false
	}
	for _, ch := range parts[0] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return len(parts[1]) <= sigV4MaxScopeComponentLen && sigV4ScopeComponentRe.MatchString(parts[1]) &&
		len(parts[2]) <= sigV4MaxScopeComponentLen && sigV4ScopeComponentRe.MatchString(parts[2])
}

func parseSigV4Credential(cred string) (keyID, date string, ok bool) {
	if cred == "" {
		return "", "", false
	}
	parts := strings.Split(cred, "/")
	if len(parts) != 5 {
		return "", "", false
	}
	if !sigV4AccessKeyAnchored.MatchString(parts[0]) {
		return "", "", false
	}
	if !isSigV4Scope(strings.Join(parts[1:], "/")) {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func validSigV4SignedHeaders(raw string) bool {
	if raw == "" {
		return false
	}
	hasHost := false
	prev := ""
	for _, name := range strings.Split(raw, ";") {
		if !sigV4SignedHeaderNameRe.MatchString(name) {
			return false
		}
		if prev != "" && name <= prev {
			return false
		}
		prev = name
		if name == "host" {
			hasHost = true
		}
	}
	return hasHost
}

func extractSigV4FieldsLiteralKeyed(rawQuery string) (map[string]string, bool) {
	known := map[string]struct{}{
		"X-Amz-Algorithm":     {},
		"X-Amz-Credential":    {},
		"X-Amz-Date":          {},
		"X-Amz-Signature":     {},
		"X-Amz-Expires":       {},
		"X-Amz-SignedHeaders": {},
	}
	out := map[string]string{}
	if rawQuery == "" {
		return out, true
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		rawKey, rawValue, ok := strings.Cut(pair, "=")
		if !ok {
			if _, isKnown := known[rawKey]; isKnown {
				return nil, false
			}
			continue
		}
		if _, isKnown := known[rawKey]; !isKnown {
			continue
		}
		if _, dup := out[rawKey]; dup {
			return nil, false
		}
		decodedValue, err := url.QueryUnescape(rawValue)
		if err != nil {
			return nil, false
		}
		out[rawKey] = decodedValue
	}
	return out, true
}

func isAWSEndpointHost(hostname string) bool {
	if hostname == "" {
		return false
	}
	h := strings.ToLower(hostname)
	for _, suf := range sigV4AmazonHostSuffixes {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

// scrubSigV4Credential clones parsed and masks ONLY the access-key component of
// X-Amz-Credential, leaving parameter order and all other parameters intact
// so secrets elsewhere in the URL remain detectable.
func scrubSigV4Credential(parsed *url.URL, akia string) *url.URL {
	if parsed == nil || akia == "" || parsed.RawQuery == "" {
		return parsed
	}
	pairs := strings.Split(parsed.RawQuery, "&")
	credPairs := 0
	credIdx := -1
	for i, pair := range pairs {
		k, _, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if k == sigV4CredentialQueryKey {
			credPairs++
			credIdx = i
		}
	}
	if credPairs != 1 || credIdx < 0 {
		return parsed
	}
	pair := pairs[credIdx]
	_, encodedValue, _ := strings.Cut(pair, "=")
	decodedValue, err := url.QueryUnescape(encodedValue)
	if err != nil {
		return parsed
	}
	scopeParts := strings.SplitN(decodedValue, "/", 2)
	if len(scopeParts) == 0 || len(scopeParts[0]) != sigV4AccessKeyLength || scopeParts[0] != akia {
		return parsed
	}
	placeholder := strings.Repeat(string(sigV4AccessKeyPlaceholderRune), len(scopeParts[0]))
	rebuiltDecoded := placeholder
	if len(scopeParts) == 2 {
		rebuiltDecoded = placeholder + "/" + scopeParts[1]
	}
	pairs[credIdx] = sigV4CredentialQueryKey + "=" + url.QueryEscape(rebuiltDecoded)
	clone := *parsed
	clone.RawQuery = strings.Join(pairs, "&")
	return &clone
}
