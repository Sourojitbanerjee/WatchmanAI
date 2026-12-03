// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package securefile

import "os"

func openRegularNonblocking(_ string) (*os.File, error) {
	return nil, ErrUnsupportedSecureOpen
}
