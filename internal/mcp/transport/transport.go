// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package transport provides bounded JSON-RPC 2.0 message framing across
// stdio (newline-delimited), Streamable HTTP, SSE, and WebSocket transports.
package transport

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxLineSize bounds single framed JSON-RPC messages (10 MiB).
	MaxLineSize = 10 * 1024 * 1024
)

var (
	// ErrMessageTooLarge indicates a message exceeded MaxLineSize / configured frame limit.
	ErrMessageTooLarge = errors.New("mcp transport: message exceeds maximum size limit")
	// ErrIncompleteResponse indicates upstream EOF or read failure interrupted a stream.
	ErrIncompleteResponse = errors.New("mcp transport: incomplete upstream response")
)

// MessageReader reads single framed JSON-RPC messages safely.
type MessageReader interface {
	ReadMessage() ([]byte, error)
}

// MessageWriter writes single framed JSON-RPC messages safely.
type MessageWriter interface {
	WriteMessage(msg []byte) error
}

// StdioReader reads newline-delimited JSON-RPC messages up to maxBytes.
type StdioReader struct {
	scanner  *bufio.Scanner
	maxBytes int
}

// NewStdioReader creates a StdioReader bounded to MaxLineSize.
func NewStdioReader(r io.Reader) *StdioReader {
	return NewStdioReaderWithLimit(r, MaxLineSize)
}

// NewStdioReaderWithLimit creates a StdioReader bounded to maxBytes.
func NewStdioReaderWithLimit(r io.Reader, maxBytes int) *StdioReader {
	if maxBytes <= 0 {
		maxBytes = MaxLineSize
	}
	s := bufio.NewScanner(r)
	initBuf := min(64*1024, maxBytes)
	s.Buffer(make([]byte, 0, initBuf), maxBytes)
	return &StdioReader{scanner: s, maxBytes: maxBytes}
}

// ReadMessage returns the next non-empty line without exceeding maxBytes.
func (sr *StdioReader) ReadMessage() ([]byte, error) {
	for sr.scanner.Scan() {
		line := bytes.TrimSpace(sr.scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		out := make([]byte, len(line))
		copy(out, line)
		return out, nil
	}
	if err := sr.scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w (%d bytes)", ErrMessageTooLarge, sr.maxBytes)
		}
		return nil, fmt.Errorf("reading message: %w", err)
	}
	return nil, io.EOF
}

// StdioWriter writes newline-delimited JSON-RPC messages atomically per frame.
type StdioWriter struct {
	w        io.Writer
	maxBytes int
}

// NewStdioWriter creates a StdioWriter bounded to MaxLineSize.
func NewStdioWriter(w io.Writer) *StdioWriter {
	return &StdioWriter{w: w, maxBytes: MaxLineSize}
}

// WriteMessage sends msg followed by '\n' in one write call to prevent interleaving.
func (sw *StdioWriter) WriteMessage(msg []byte) error {
	limit := sw.maxBytes
	if limit <= 0 {
		limit = MaxLineSize
	}
	if len(msg) > limit {
		return fmt.Errorf("%w (%d > %d)", ErrMessageTooLarge, len(msg), limit)
	}
	buf := make([]byte, len(msg)+1)
	copy(buf, msg)
	buf[len(msg)] = '\n'
	n, err := sw.w.Write(buf)
	if err != nil {
		return fmt.Errorf("writing message: %w", err)
	}
	if n != len(buf) {
		return io.ErrShortWrite
	}
	return nil
}
