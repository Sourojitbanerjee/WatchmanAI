// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"regexp"
	"strings"
)

// URLInput applies WHATWG basic URL parser preprocessing: trim outer C0/space
// bytes and strip embedded ASCII tabs, LF, and CR characters.
func URLInput(value string) string {
	value = strings.TrimFunc(value, func(r rune) bool { return r <= 0x20 })
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, value)
}

var hierarchicalScheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.\-]*://`)

// HasHierarchicalScheme reports whether value begins with an RFC 3986 scheme:// prefix.
func HasHierarchicalScheme(value string) bool {
	return hierarchicalScheme.MatchString(value)
}
