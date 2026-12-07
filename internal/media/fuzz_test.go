// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package media

import "testing"

func FuzzStripMetadata(f *testing.F) {
	f.Add("image/jpeg", []byte{0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x04, 'a', 'b', 0xFF, 0xD9})
	f.Add("image/png", append(append([]byte{}, pngSignature...), 0, 0, 0, 0, 'I', 'E', 'N', 'D', 0, 0, 0, 0))
	f.Add("image/png", []byte("corrupt-png-bytes"))

	f.Fuzz(func(t *testing.T, ct string, data []byte) {
		_, _ = StripMetadata(ct, data)
	})
}
