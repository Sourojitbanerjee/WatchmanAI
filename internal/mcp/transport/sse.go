// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// ErrInvalidSSE reports malformed SSE text (invalid UTF-8, NUL, or control
// characters) that could desynchronize downstream SSE consumers.
var ErrInvalidSSE = errors.New("mcp transport: malformed SSE event")

// SSEReader reads Server-Sent Events up to maxEventBytes per event.
type SSEReader struct {
	scanner       *bufio.Scanner
	maxEventBytes int
	lastEventID   string
	lastEventType string
	lastRetry     string
}

// NewSSEReader parses an SSE response stream with MaxLineSize framing bound.
func NewSSEReader(r io.Reader) *SSEReader {
	return NewSSEReaderWithLimit(r, MaxLineSize)
}

// NewSSEReaderWithLimit parses an SSE response stream up to maxBytes per line/event.
func NewSSEReaderWithLimit(r io.Reader, maxBytes int) *SSEReader {
	if maxBytes <= 0 {
		maxBytes = MaxLineSize
	}
	s := bufio.NewScanner(r)
	initBuf := min(64*1024, maxBytes)
	s.Buffer(make([]byte, 0, initBuf), maxBytes)
	s.Split(newSSELineSplitter())
	return &SSEReader{scanner: s, maxEventBytes: maxBytes}
}

// LastEventID returns the most recent SSE id field seen.
func (sr *SSEReader) LastEventID() string { return sr.lastEventID }

// LastEventType returns the event field for the most recently read SSE event.
func (sr *SSEReader) LastEventType() string { return sr.lastEventType }

// ReadMessage returns the concatenated data lines for the next SSE event.
func (sr *SSEReader) ReadMessage() ([]byte, error) {
	var data []string
	eventBytes := 0
	hasData := false
	sr.lastEventType = ""
	sr.lastRetry = ""

	for sr.scanner.Scan() {
		line := sr.scanner.Text()
		if !utf8.ValidString(line) || strings.ContainsRune(line, 0) {
			return nil, fmt.Errorf("%w: invalid UTF-8 or NUL byte", ErrInvalidSSE)
		}
		if line == "" {
			if hasData {
				return []byte(strings.Join(data, "\n")), nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, hasColon := strings.Cut(line, ":")
		if hasColon && strings.HasPrefix(val, " ") {
			val = val[1:]
		}
		switch field {
		case "data":
			hasData = true
			eventBytes += len(val) + 1
			if eventBytes > sr.maxEventBytes {
				return nil, fmt.Errorf("%w: SSE event exceeded %d bytes", ErrMessageTooLarge, sr.maxEventBytes)
			}
			data = append(data, val)
		case "event":
			if strings.ContainsAny(val, "\r\n") || containsSSEControl(val) {
				return nil, fmt.Errorf("%w: invalid event field", ErrInvalidSSE)
			}
			if len(val) > sr.maxEventBytes {
				return nil, fmt.Errorf("%w: SSE event exceeded %d bytes", ErrMessageTooLarge, sr.maxEventBytes)
			}
			sr.lastEventType = val
		case "id":
			if !utf8.ValidString(val) || strings.ContainsRune(val, 0) {
				return nil, fmt.Errorf("%w: invalid id field", ErrInvalidSSE)
			}
			if len(val) > sr.maxEventBytes {
				return nil, fmt.Errorf("%w: SSE event exceeded %d bytes", ErrMessageTooLarge, sr.maxEventBytes)
			}
			sr.lastEventID = val
		case "retry":
			sr.lastRetry = val
		}
	}
	if err := sr.scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w: SSE line exceeded %d bytes", ErrMessageTooLarge, sr.maxEventBytes)
		}
		return nil, fmt.Errorf("%w: reading SSE stream: %w", ErrIncompleteResponse, err)
	}
	if hasData {
		// Trailing EOF mid-event without blank line delimiter: fail closed so truncated
		// partial SSE payloads are flagged instead of treated as complete JSON-RPC.
		return nil, fmt.Errorf("%w: SSE stream ended mid-event", ErrIncompleteResponse)
	}
	return nil, io.EOF
}

func newSSELineSplitter() func(data []byte, atEOF bool) (int, []byte, error) {
	first := true
	pendingLF := false
	return func(data []byte, atEOF bool) (int, []byte, error) {
		if atEOF && len(data) == 0 {
			return 0, nil, nil
		}
		skip := 0
		if first {
			if len(data) < len(utf8BOM) && !atEOF && bytes.HasPrefix(utf8BOM, data) {
				return 0, nil, nil
			}
			first = false
			if bytes.HasPrefix(data, utf8BOM) {
				skip = len(utf8BOM)
			}
		}
		if pendingLF {
			pendingLF = false
			if len(data) > skip && data[skip] == '\n' {
				skip++
			}
		}
		rest := data[skip:]
		if len(rest) == 0 && skip > 0 {
			return skip, nil, nil
		}
		if i := lineEndIndex(rest); i >= 0 {
			if rest[i] == '\n' {
				return skip + i + 1, rest[:i], nil
			}
			if i+1 < len(rest) && rest[i+1] == '\n' {
				return skip + i + 2, rest[:i], nil
			}
			if i+1 == len(rest) {
				pendingLF = true
			}
			return skip + i + 1, rest[:i], nil
		}
		if atEOF {
			return len(data), rest, nil
		}
		return skip, nil, nil
	}
}

func containsSSEControl(s string) bool {
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t') {
			return true
		}
	}
	return false
}

func lineEndIndex(b []byte) int {
	end := len(b)
	if lf := bytes.IndexByte(b, '\n'); lf >= 0 {
		end = lf
	}
	if cr := bytes.IndexByte(b[:end], '\r'); cr >= 0 {
		return cr
	}
	if end < len(b) {
		return end
	}
	return -1
}
