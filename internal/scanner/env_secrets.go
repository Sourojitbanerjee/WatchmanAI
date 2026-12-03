// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

const (
	envLeakMinEntropy        = 3.0
	minOpaqueTokenLen        = 16
	maxSecretsFileLineLen    = 4096
	maxSecretsFileEntries    = 10000
	minWindowsDriveParts     = 2
	minWindowsUNCParts       = 4
	windowsPathRejectChars   = `<>:"/|?*%&#;+=`
)

var nonSecretEnvNames = map[string]struct{}{
	"PWD": {}, "OLDPWD": {}, "HOME": {}, "PATH": {},
	"TMPDIR": {}, "TEMP": {}, "TMP": {},
	"_": {},
	"USER": {}, "LOGNAME": {}, "USERNAME": {}, "HOSTNAME": {}, "HOST": {},
	"SHELL": {}, "SHLVL": {}, "TERM": {}, "TERM_PROGRAM": {},
	"COLORTERM": {}, "COLORFGBG": {},
	"LANG": {}, "LANGUAGE": {},
	"DISPLAY": {}, "WAYLAND_DISPLAY": {},
	"EDITOR": {}, "VISUAL": {}, "PAGER": {}, "LESS": {},
	"LS_COLORS": {}, "LSCOLORS": {},
	"DBUS_SESSION_BUS_ADDRESS": {}, "SSH_AUTH_SOCK": {},
	"GITHUB_API_URL": {}, "GITHUB_GRAPHQL_URL": {}, "GITHUB_SERVER_URL": {},
	"GOPATH": {}, "GOROOT": {}, "GOBIN": {},
	"PYTHONPATH": {}, "PYTHONHOME": {}, "NODE_PATH": {},
	"MANPATH": {}, "INFOPATH": {},
	"PS1": {}, "PS2": {}, "PS3": {}, "PS4": {},
	"USERPROFILE": {}, "APPDATA": {}, "LOCALAPPDATA": {},
	"PROGRAMFILES": {}, "PROGRAMDATA": {},
	"SYSTEMROOT": {}, "WINDIR": {}, "COMSPEC": {},
	"COMPUTERNAME": {}, "PATHEXT": {}, "SESSIONNAME": {},
}

var nonSecretEnvPrefixes = []string{"LC_", "XDG_"}

func isNonSecretEnvName(name string) bool {
	upper := strings.ToUpper(name)
	if _, ok := nonSecretEnvNames[upper]; ok {
		return true
	}
	for _, prefix := range nonSecretEnvPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

func looksLikeOpaqueToken(seg string) bool {
	body := strings.TrimPrefix(seg, "/")
	if strings.Contains(body, "/") {
		return false
	}
	return len(body) >= minOpaqueTokenLen && ShannonEntropy(body) > envLeakMinEntropy
}

func isPathShapedValue(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	v := strings.TrimSpace(value)
	if v == "" || strings.ContainsAny(v, "+=") {
		return false
	}
	if isWindowsPathShapedValue(value) {
		return true
	}
	if strings.Contains(v, ":") {
		for _, seg := range strings.Split(v, ":") {
			if seg == "" || !strings.HasPrefix(seg, "/") {
				return false
			}
			if looksLikeOpaqueToken(seg) {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(v, "~/") {
		rest := strings.TrimPrefix(v, "~/")
		return strings.Contains(rest, "/") || strings.HasPrefix(rest, ".")
	}
	if strings.HasPrefix(v, "/") {
		return strings.Contains(strings.TrimPrefix(v, "/"), "/")
	}
	return false
}

func isWindowsPathShapedValue(v string) bool {
	if !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	v = strings.TrimSpace(v)
	var rest string
	minComponents := minWindowsDriveParts
	switch {
	case len(v) >= 3 && v[1] == ':' && v[2] == '\\' && isASCIILetter(v[0]):
		rest = v[3:]
	case strings.HasPrefix(v, `\\`):
		rest = v[2:]
		minComponents = minWindowsUNCParts
	default:
		return false
	}
	parts := strings.Split(rest, `\`)
	if len(parts) < minComponents {
		return false
	}
	for _, c := range parts {
		if c == "" || c == "." || c == ".." || strings.ContainsAny(c, windowsPathRejectChars) {
			return false
		}
	}
	return true
}

func extractEnvSecretsFromEnviron(environ []string, minLen int) []string {
	if minLen <= 0 {
		minLen = 16
	}
	var secrets []string
	for _, env := range environ {
		parts := strings.SplitN(env, "=", 2)
		if len(parts) != 2 {
			continue
		}
		name, value := parts[0], parts[1]
		if isNonSecretEnvName(name) || isPathShapedValue(value) {
			continue
		}
		if len(value) < minLen || ShannonEntropy(value) <= envLeakMinEntropy {
			continue
		}
		secrets = append(secrets, value)
	}
	return secrets
}

func extractEnvSecrets(minLen int) []string {
	return extractEnvSecretsFromEnviron(os.Environ(), minLen)
}

// LoadSecretsFile reads literal secrets from path (one per line) using
// symlink/FIFO/permission-safe bounded reads.
func LoadSecretsFile(path string, minLen int) ([]string, error) {
	if minLen <= 0 {
		minLen = 16
	}
	raw, err := securefile.Read(path, securefile.Options{
		MaxBytes:        16 * 1024 * 1024,
		DisallowedPerms: securefile.DisallowGroupOrWorldWrite,
		RejectSymlink:   true,
	})
	if err != nil {
		return nil, fmt.Errorf("secrets_file %q: %w", path, err)
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	const scanBufMax = maxSecretsFileLineLen*2 + 4096
	sc.Buffer(make([]byte, 0, scanBufMax), scanBufMax)

	var secrets []string
	lineNum := 0
	first := true
	for sc.Scan() {
		lineNum++
		line := sc.Text()
		if first {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
			first = false
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			continue
		}
		if strings.ContainsRune(line, '\x00') || len(line) > maxSecretsFileLineLen || len(line) < minLen {
			continue
		}
		if len(secrets) >= maxSecretsFileEntries {
			break
		}
		secrets = append(secrets, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading secrets_file %q: %w", path, err)
	}
	return secrets, nil
}

type compiledKnownSecret struct {
	label     string
	digest    string
	normalized string
	canonical  string
	b64Std     string
	b64Raw     string
	b64URL     string
	hexLower   string
	b32Std     string
	b32Raw     string
}

func compileKnownSecrets(label string, values []string) []compiledKnownSecret {
	seen := make(map[string]struct{}, len(values))
	out := make([]compiledKnownSecret, 0, len(values))
	for _, raw := range values {
		norm := normalize.ForDLP(raw)
		if len(norm) < 8 {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		sum := sha256.Sum256([]byte(norm))
		out = append(out, compiledKnownSecret{
			label:      label,
			digest:     fmt.Sprintf("%x", sum[:6]),
			normalized: norm,
			canonical:  canonicalizeCanaryText(strings.ToLower(norm)),
			b64Std:     base64.StdEncoding.EncodeToString([]byte(norm)),
			b64Raw:     base64.RawStdEncoding.EncodeToString([]byte(norm)),
			b64URL:     base64.RawURLEncoding.EncodeToString([]byte(norm)),
			hexLower:   hex.EncodeToString([]byte(norm)),
			b32Std:     base32.StdEncoding.EncodeToString([]byte(norm)),
			b32Raw:     rawBase32Std.EncodeToString([]byte(norm)),
		})
	}
	return out
}

func matchKnownSecrets(secrets []compiledKnownSecret, viewText, viewLabel string) []TextDLPMatch {
	if len(secrets) == 0 || viewText == "" {
		return nil
	}
	lowerView := strings.ToLower(viewText)
	canonView := strings.ToLower(canonicalizeCanaryText(lowerView))
	var matches []TextDLPMatch
	for _, ks := range secrets {
		var enc string
		pos := -1
		switch {
		case strings.Contains(viewText, ks.normalized):
			pos = strings.Index(viewText, ks.normalized)
		case strings.Contains(viewText, ks.b64Std):
			enc = encodingBase64
			pos = strings.Index(viewText, ks.b64Std)
		case strings.Contains(viewText, ks.b64Raw):
			enc = encodingBase64
			pos = strings.Index(viewText, ks.b64Raw)
		case strings.Contains(viewText, ks.b64URL):
			enc = encodingBase64
			pos = strings.Index(viewText, ks.b64URL)
		case strings.Contains(lowerView, ks.hexLower):
			enc = encodingHex
			pos = strings.Index(lowerView, ks.hexLower)
		case strings.Contains(strings.ToUpper(viewText), ks.b32Std):
			enc = encodingBase32
		case strings.Contains(strings.ToUpper(viewText), ks.b32Raw):
			enc = encodingBase32
		case ks.canonical != "" && len(ks.canonical) >= 8 && strings.Contains(canonView, ks.canonical):
			enc = "split"
		}
		if pos >= 0 || enc != "" {
			matches = append(matches, TextDLPMatch{
				PatternName:      ks.label,
				Severity:         "critical",
				Encoded:          enc,
				ViewLabel:        viewLabel,
				Position:         max(pos, 0),
				RedactedEvidence: ks.label + "#" + ks.digest + ":" + finding.RedactValue(ks.normalized),
			})
		}
	}
	return matches
}
