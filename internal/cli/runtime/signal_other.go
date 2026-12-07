// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package runtime

import "os"

func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}
