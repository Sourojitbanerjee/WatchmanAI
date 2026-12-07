// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestStripJPEGAndPNGMetadataAndTrailingPadding(t *testing.T) {
	t.Parallel()

	// Construct valid minimal JPEG with APP1 EXIF segment + SOS + EOI + trailing payload.
	var jpg bytes.Buffer
	jpg.Write([]byte{0xFF, 0xD8})                                     // SOI
	jpg.Write([]byte{0xFF, 0xE0, 0x00, 0x04, 'J', 'F'})               // APP0 kept
	jpg.Write([]byte{0xFF, 0xE1, 0x00, 0x06, 'E', 'X', 'I', 'F'})     // APP1 stripped
	jpg.Write([]byte{0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0x11, 0x22}) // SOS + entropy
	jpg.Write([]byte{0xFF, 0xD9})                                     // EOI
	jpg.WriteString("TRAILING_STEG_PAYLOAD")

	resJpg, err := StripMetadata("image/jpeg", jpg.Bytes())
	if err != nil {
		t.Fatalf("StripMetadata JPEG: %v", err)
	}
	if !resJpg.Changed() || resJpg.SegmentsRemoved != 1 || resJpg.TrailingBytesDropped == 0 {
		t.Fatalf("unexpected JPEG strip result: %+v", resJpg)
	}
	if bytes.Contains(resJpg.Data, []byte("EXIF")) || bytes.Contains(resJpg.Data, []byte("TRAILING_STEG")) {
		t.Fatalf("stripped JPEG still contains EXIF/trailing payload")
	}

	// Construct valid minimal PNG with IHDR + tEXt + eXIf + IEND + trailing padding.
	pngChunk := func(typ string, payload []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, uint32(len(payload)))
		b.WriteString(typ)
		b.Write(payload)
		b.Write([]byte{0, 0, 0, 0}) // stub CRC
		return b.Bytes()
	}
	var pngBuf bytes.Buffer
	pngBuf.Write(pngSignature)
	pngBuf.Write(pngChunk("IHDR", []byte("1234")))
	pngBuf.Write(pngChunk("tEXt", []byte("prompt-injection-text")))
	pngBuf.Write(pngChunk("eXIf", []byte("gps-coords")))
	pngBuf.Write(pngChunk("IEND", nil))
	pngBuf.WriteString("TRAILING_PNG_STEG")

	resPng, err := StripMetadata("image/png", pngBuf.Bytes())
	if err != nil {
		t.Fatalf("StripMetadata PNG: %v", err)
	}
	if resPng.SegmentsRemoved != 2 || resPng.TrailingBytesDropped == 0 {
		t.Fatalf("unexpected PNG strip result: %+v", resPng)
	}
	if bytes.Contains(resPng.Data, []byte("prompt-injection")) || bytes.Contains(resPng.Data, []byte("gps-coords")) || bytes.Contains(resPng.Data, []byte("TRAILING_PNG_STEG")) {
		t.Fatalf("stripped PNG retained forbidden metadata or padding")
	}

	// Mismatched JPEG Content-Type fails closed.
	if _, err := StripMetadata("image/jpeg", []byte("<html>not jpeg</html>")); err == nil {
		t.Fatal("expected JPEG signature mismatch error")
	}
}
