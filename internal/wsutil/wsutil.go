// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package wsutil provides shared RFC 6455 WebSocket fragment reassembly and
// sanitized close-frame helpers used by both MCP WebSocket transport and
// Watchman's general WebSocket proxy.
package wsutil

import (
	"bytes"
	"crypto/rand"
	"net"
	"time"
	"unicode/utf8"

	"github.com/gobwas/ws"
)

const (
	// ReasonMessageTooLarge is returned when a frame or reassembled message exceeds MaxBytes.
	ReasonMessageTooLarge = "message too large"
	// MaxControlPayload is the RFC 6455 control frame payload limit.
	MaxControlPayload = 125
)

// FragmentState accumulates WebSocket message fragments up to MaxBytes.
type FragmentState struct {
	Opcode   ws.OpCode
	buf      bytes.Buffer
	MaxBytes int
	Active   bool
}

// Process validates a data/continuation header + payload slice and reassembles fragmented frames.
// When closeCode != 0, callers must terminate the connection with (closeCode, closeReason).
func (f *FragmentState) Process(hdr ws.Header, payload []byte) (complete bool, msg []byte, closeCode ws.StatusCode, closeReason string) {
	maxBytes := f.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 1024 * 1024
	}
	switch {
	case hdr.OpCode == ws.OpContinuation && !f.Active:
		return false, nil, ws.StatusProtocolError, "unexpected continuation frame"
	case hdr.OpCode != ws.OpContinuation && !hdr.OpCode.IsControl() && f.Active:
		return false, nil, ws.StatusProtocolError, "new data frame during active fragmentation"
	case !hdr.Fin && hdr.OpCode != ws.OpContinuation && !hdr.OpCode.IsControl():
		if hdr.Length > int64(maxBytes) || len(payload) > maxBytes {
			return false, nil, ws.StatusMessageTooBig, ReasonMessageTooLarge
		}
		f.Active = true
		f.Opcode = hdr.OpCode
		f.buf.Reset()
		_, _ = f.buf.Write(payload)
		return false, nil, 0, ""
	case hdr.OpCode == ws.OpContinuation && f.Active:
		if len(payload) > maxBytes || f.buf.Len()+len(payload) > maxBytes {
			return false, nil, ws.StatusMessageTooBig, ReasonMessageTooLarge
		}
		_, _ = f.buf.Write(payload)
		if hdr.Fin {
			out := make([]byte, f.buf.Len())
			copy(out, f.buf.Bytes())
			f.Reset()
			return true, out, 0, ""
		}
		return false, nil, 0, ""
	default:
		if len(payload) > maxBytes {
			return false, nil, ws.StatusMessageTooBig, ReasonMessageTooLarge
		}
		f.Opcode = hdr.OpCode
		return true, payload, 0, ""
	}
}

// Reset clears active fragment buffers after completion or abort.
func (f *FragmentState) Reset() {
	f.Active = false
	f.Opcode = 0
	f.buf.Reset()
}

// SanitizeCloseReason truncates reason cleanly at UTF-8 rune boundaries <= 123 bytes.
func SanitizeCloseReason(reason string) []byte {
	b := []byte(reason)
	if len(b) > 123 {
		b = b[:123]
	}
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return b
}

// WriteCloseFrame writes an unmasked server-to-client WebSocket close frame safely in one Write.
func WriteCloseFrame(conn net.Conn, code ws.StatusCode, reason string) {
	if conn == nil {
		return
	}
	payload := encodeClosePayload(code, reason)
	var buf bytes.Buffer
	_ = ws.WriteHeader(&buf, ws.Header{
		Fin:    true,
		OpCode: ws.OpClose,
		Length: int64(len(payload)),
	})
	buf.Write(payload)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buf.Bytes())
}

// WriteClientCloseFrame writes a masked client-to-server WebSocket close frame safely in one Write.
func WriteClientCloseFrame(conn net.Conn, code ws.StatusCode, reason string) {
	if conn == nil {
		return
	}
	payload := encodeClosePayload(code, reason)
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	ws.Cipher(payload, mask, 0)

	var buf bytes.Buffer
	_ = ws.WriteHeader(&buf, ws.Header{
		Fin:    true,
		OpCode: ws.OpClose,
		Masked: true,
		Mask:   mask,
		Length: int64(len(payload)),
	})
	buf.Write(payload)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buf.Bytes())
}

func encodeClosePayload(code ws.StatusCode, reason string) []byte {
	rBytes := SanitizeCloseReason(reason)
	payload := make([]byte, 2+len(rBytes))
	payload[0] = byte(code >> 8)
	payload[1] = byte(code & 0xff)
	copy(payload[2:], rBytes)
	return payload
}
