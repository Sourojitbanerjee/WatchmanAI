// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package seedprotect detects leaked BIP-39 mnemonic seed phrases with SHA-256
// checksum verification and normalization-aware tokenization.
package seedprotect

import (
	_ "embed"
	"strings"
)

//go:embed english.txt
var rawWordlist string

var wordIndex map[string]int

func init() {
	lines := strings.Split(strings.TrimSpace(rawWordlist), "\n")
	wordIndex = make(map[string]int, len(lines))
	for i, w := range lines {
		wordIndex[strings.TrimSpace(w)] = i
	}
}

// IsWord reports whether w belongs to the BIP-39 English wordlist.
func IsWord(w string) bool {
	_, ok := wordIndex[w]
	return ok
}

// IndexOf returns the 0..2047 BIP-39 index of w, or -1 if absent.
func IndexOf(w string) int {
	idx, ok := wordIndex[w]
	if !ok {
		return -1
	}
	return idx
}

// WordCount returns the number of loaded BIP-39 words (2048).
func WordCount() int {
	return len(wordIndex)
}
