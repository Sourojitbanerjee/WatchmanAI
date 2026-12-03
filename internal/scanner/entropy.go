// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"math"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
)

// ShannonEntropy returns the Shannon entropy (bits per byte) of data.
func ShannonEntropy(data string) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for i := range len(data) {
		counts[data[i]]++
	}
	length := float64(len(data))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// CalculateSubdomainEntropy computes the Shannon entropy of subdomain labels
// left of the apex (last two labels), returning 0 when excluded or <3 labels.
func CalculateSubdomainEntropy(hostname string, exclusions []string) float64 {
	h := destination.NormalizeHost(hostname)
	if h == "" || destination.MatchesDomainList(h, exclusions) {
		return 0
	}
	labels := strings.Split(h, ".")
	if len(labels) < 3 {
		return 0
	}
	sub := strings.Join(labels[:len(labels)-2], ".")
	return ShannonEntropy(sub)
}
