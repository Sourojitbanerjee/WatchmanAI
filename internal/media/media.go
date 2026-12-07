// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package media provides surgical JPEG/PNG metadata stripping and audio/video
// media policy enforcement without re-encoding image pixels.
package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"mime"
	"strings"
)

var (
	// ErrInvalidJPEG reports malformed or truncated JPEG streams.
	ErrInvalidJPEG = errors.New("media: invalid or truncated JPEG")
	// ErrInvalidPNG reports malformed or truncated PNG streams.
	ErrInvalidPNG = errors.New("media: invalid or truncated PNG")
)

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}

// StripResult summarizes image metadata/padding sanitization.
type StripResult struct {
	Data                 []byte
	SegmentsRemoved      int
	BytesRemoved         int
	TrailingBytesDropped int
	Format               string
}

// Changed reports whether image bytes were modified.
func (r *StripResult) Changed() bool {
	return r != nil && (r.SegmentsRemoved > 0 || r.TrailingBytesDropped > 0)
}

// IsAudioOrVideo reports whether contentType declares an audio/* or video/* MIME type.
func IsAudioOrVideo(contentType string) bool {
	mt := canonicalMediaType(contentType)
	return strings.HasPrefix(mt, "audio/") || strings.HasPrefix(mt, "video/")
}

// IsSupportedImage reports whether contentType declares JPEG/PNG/GIF/WebP/BMP/ICO.
func IsSupportedImage(contentType string) bool {
	switch canonicalMediaType(contentType) {
	case "image/jpeg", "image/jpg", "image/pjpeg", "image/png", "image/gif", "image/webp", "image/bmp":
		return true
	default:
		return false
	}
}

// StripMetadata strips EXIF/XMP/IPTC/ICC/text metadata chunks and trailing padding
// from JPEG and PNG images without decoding/re-encoding pixel frames.
func StripMetadata(contentType string, data []byte) (*StripResult, error) {
	switch canonicalMediaType(contentType) {
	case "image/jpeg", "image/jpg", "image/pjpeg":
		return stripJPEG(data)
	case "image/png":
		return stripPNG(data)
	default:
		return &StripResult{Data: data, Format: "unknown"}, nil
	}
}

func stripJPEG(data []byte) (*StripResult, error) {
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return nil, fmt.Errorf("%w: missing SOI marker", ErrInvalidJPEG)
	}
	var out bytes.Buffer
	out.Grow(len(data))
	out.Write([]byte{0xFF, 0xD8})

	res := &StripResult{Format: "jpeg"}
	pos := 2
	for pos < len(data) {
		if data[pos] != 0xFF {
			return nil, fmt.Errorf("%w: unexpected byte at offset %d", ErrInvalidJPEG, pos)
		}
		for pos < len(data) && data[pos] == 0xFF {
			pos++
		}
		if pos >= len(data) {
			return nil, fmt.Errorf("%w: truncated marker", ErrInvalidJPEG)
		}
		marker := data[pos]
		pos++

		// Standalone markers (RST0-7, TEM, SOI, EOI).
		if marker == 0x00 || (marker >= 0xD0 && marker <= 0xD7) || marker == 0x01 || marker == 0xD8 {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			continue
		}
		if marker == 0xD9 {
			out.Write([]byte{0xFF, 0xD9})
			if pos < len(data) {
				res.TrailingBytesDropped = len(data) - pos
				res.BytesRemoved += res.TrailingBytesDropped
			}
			res.Data = out.Bytes()
			return res, nil
		}

		if pos+2 > len(data) {
			return nil, fmt.Errorf("%w: truncated segment length", ErrInvalidJPEG)
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(data) {
			return nil, fmt.Errorf("%w: invalid segment length %d", ErrInvalidJPEG, segLen)
		}
		segEnd := pos + segLen

		// Start of Scan (0xDA): copy SOS header + compressed entropy scan until EOI.
		if marker == 0xDA {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			out.Write(data[pos:segEnd])
			pos = segEnd
			eoi := findJPEGEOI(data, pos)
			if eoi < 0 {
				return nil, fmt.Errorf("%w: missing EOI marker", ErrInvalidJPEG)
			}
			out.Write(data[pos:eoi])
			out.Write([]byte{0xFF, 0xD9})
			if eoi+2 < len(data) {
				res.TrailingBytesDropped = len(data) - (eoi + 2)
				res.BytesRemoved += res.TrailingBytesDropped
			}
			res.Data = out.Bytes()
			return res, nil
		}

		// Strip APP1(0xE1 EXIF/XMP), APP2(0xE2 ICC), APP13(0xED IPTC), APP12(0xEC), COM(0xFE).
		stripSeg := marker == 0xE1 || marker == 0xE2 || marker == 0xEC || marker == 0xED || marker == 0xFE
		if stripSeg {
			res.SegmentsRemoved++
			res.BytesRemoved += 2 + segLen
		} else {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			out.Write(data[pos:segEnd])
		}
		pos = segEnd
	}
	return nil, fmt.Errorf("%w: missing SOS/EOI markers", ErrInvalidJPEG)
}

func findJPEGEOI(data []byte, start int) int {
	for i := start; i+1 < len(data); i++ {
		if data[i] == 0xFF && data[i+1] == 0xD9 {
			return i
		}
	}
	return -1
}

func stripPNG(data []byte) (*StripResult, error) {
	if len(data) < len(pngSignature) || !bytes.Equal(data[:len(pngSignature)], pngSignature) {
		return nil, fmt.Errorf("%w: invalid PNG signature", ErrInvalidPNG)
	}
	var out bytes.Buffer
	out.Grow(len(data))
	out.Write(pngSignature)

	res := &StripResult{Format: "png"}
	pos := len(pngSignature)
	for pos < len(data) {
		if pos+12 > len(data) {
			return nil, fmt.Errorf("%w: truncated PNG chunk header", ErrInvalidPNG)
		}
		chunkLen := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		if chunkLen < 0 || pos+12+chunkLen > len(data) {
			return nil, fmt.Errorf("%w: invalid PNG chunk length %d", ErrInvalidPNG, chunkLen)
		}
		chunkType := string(data[pos+4 : pos+8])
		chunkEnd := pos + 12 + chunkLen

		if chunkType == "tEXt" || chunkType == "iTXt" || chunkType == "zTXt" || chunkType == "eXIf" {
			res.SegmentsRemoved++
			res.BytesRemoved += 12 + chunkLen
		} else {
			out.Write(data[pos:chunkEnd])
		}
		pos = chunkEnd
		if chunkType == "IEND" {
			if pos < len(data) {
				res.TrailingBytesDropped = len(data) - pos
				res.BytesRemoved += res.TrailingBytesDropped
			}
			res.Data = out.Bytes()
			return res, nil
		}
	}
	return nil, fmt.Errorf("%w: missing IEND chunk", ErrInvalidPNG)
}

func canonicalMediaType(ct string) string {
	mt, _, err := mime.ParseMediaType(strings.TrimSpace(ct))
	if err != nil {
		return strings.ToLower(strings.TrimSpace(ct))
	}
	return strings.ToLower(mt)
}
