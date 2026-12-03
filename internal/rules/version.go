// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strconv"
	"strings"
)

// CalVer represents a calendar bundle version in YYYY.MM.patch form.
type CalVer struct {
	Year  int
	Month int
	Patch int
}

// ParseCalVer parses and validates a YYYY.MM.patch CalVer string.
func ParseCalVer(s string) (CalVer, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return CalVer{}, fmt.Errorf("calver: expected 3 segments, got %d in %q", len(parts), s)
	}
	yearStr := parts[0]
	if len(yearStr) != 4 || !isDigits(yearStr) || yearStr[0] == '0' {
		return CalVer{}, fmt.Errorf("calver: year must be 4 digits without leading zero, got %q", yearStr)
	}
	year, err := strconv.Atoi(yearStr)
	if err != nil {
		return CalVer{}, fmt.Errorf("calver: invalid year %q: %w", yearStr, err)
	}

	monthStr := parts[1]
	if len(monthStr) == 0 || len(monthStr) > 2 || !isDigits(monthStr) {
		return CalVer{}, fmt.Errorf("calver: month must be 1-2 digits, got %q", monthStr)
	}
	month, err := strconv.Atoi(monthStr)
	if err != nil {
		return CalVer{}, fmt.Errorf("calver: invalid month %q: %w", monthStr, err)
	}
	if month < 1 || month > 12 {
		return CalVer{}, fmt.Errorf("calver: month must be 1-12, got %d", month)
	}

	patchStr := parts[2]
	if len(patchStr) == 0 || !isDigits(patchStr) {
		return CalVer{}, fmt.Errorf("calver: patch must contain digits only, got %q", patchStr)
	}
	patch, err := strconv.Atoi(patchStr)
	if err != nil {
		return CalVer{}, fmt.Errorf("calver: invalid patch %q: %w", patchStr, err)
	}
	return CalVer{Year: year, Month: month, Patch: patch}, nil
}

// Compare orders v against other numerically per segment.
func (v CalVer) Compare(other CalVer) int {
	if v.Year != other.Year {
		return cmpInt(v.Year, other.Year)
	}
	if v.Month != other.Month {
		return cmpInt(v.Month, other.Month)
	}
	return cmpInt(v.Patch, other.Patch)
}

// String returns YYYY.MM.patch with zero-padded month.
func (v CalVer) String() string {
	return fmt.Sprintf("%04d.%02d.%d", v.Year, v.Month, v.Patch)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
