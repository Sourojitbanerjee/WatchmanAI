// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"testing"
)

func TestMainVersionExit(t *testing.T) {
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()
	os.Args = []string{"watchman", "version"}
	main()
}
