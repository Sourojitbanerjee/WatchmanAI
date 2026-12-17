// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// SSE parser errors. Truncated events and oversized events are explicit failures
// so callers can fail closed instead of treating partial content as clean.
var (
	ErrEventTooLarge = errors.New("httpstream: SSE event exceeds size limit")
	ErrIncompleteSSE = errors.New("httpstream: SSE stream ended mid-event")
)

// SSEEvent is one decoded Server-Sent Event.
type SSEEvent struct {
	Event string
	ID    string
	Data  []byte
}

// SSEReader parses an SSE stream with bounded memory. It reads one event at a
// time and never buffers more than maxEventBytes of data.
type SSEReader struct {
	scanner       *bufio.Scanner
	maxEventBytes int
}

// NewSSEReader parses SSE using maxEventBytes as the per-line and per-event cap.
func NewSSEReader(r io.Reader, maxEventBytes int) *SSEReader {
	if maxEventBytes <= 0 {
		maxEventBytes = 1024 * 1024
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, min(64*1024, maxEventBytes)), maxEventBytes)
	sc.Split(splitSSELines)
	return &SSEReader{scanner: sc, maxEventBytes: maxEventBytes}
}

// Next returns the next complete event. A blank line ends an event.
func (sr *SSEReader) Next() (SSEEvent, error) {
	var ev SSEEvent
	var data []string
	eventBytes := 0
	hasData := false
	for sr.scanner.Scan() {
		line := sr.scanner.Text()
		if line == "" {
			if hasData {
				ev.Data = []byte(strings.Join(data, "\n"))
				return ev, nil
			}
			ev.Event, ev.ID = "", ""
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
				return SSEEvent{}, fmt.Errorf("%w: %d bytes", ErrEventTooLarge, sr.maxEventBytes)
			}
			data = append(data, val)
		case "event":
			ev.Event = val
		case "id":
			if utf8.ValidString(val) && !strings.ContainsRune(val, 0) {
				ev.ID = val
			}
		case "retry":
			// Reconnection tuning is parsed and ignored; Watchman does not auto-reconnect.
		}
	}
	if err := sr.scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return SSEEvent{}, fmt.Errorf("%w: line exceeds %d bytes", ErrEventTooLarge, sr.maxEventBytes)
		}
		return SSEEvent{}, fmt.Errorf("%w: %v", ErrIncompleteSSE, err)
	}
	if hasData {
		return SSEEvent{}, ErrIncompleteSSE
	}
	return SSEEvent{}, io.EOF
}

func splitSSELines(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		if data[i] == '\r' {
			if i+1 < len(data) {
				if data[i+1] == '\n' {
					return i + 2, data[:i], nil
				}
				return i + 1, data[:i], nil
			}
			if atEOF {
				return i + 1, data[:i], nil
			}
			return 0, nil, nil
		}
		return i + 1, data[:i], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// FormatEvent writes an SSE event preserving event type, id and multi-line data.
func FormatEvent(w io.Writer, ev SSEEvent) error {
	if ev.Event != "" {
		if _, err := fmt.Fprintf(w, "event: %s\n", ev.Event); err != nil {
			return err
		}
	}
	if ev.ID != "" {
		if _, err := fmt.Fprintf(w, "id: %s\n", ev.ID); err != nil {
			return err
		}
	}
	for _, line := range strings.Split(string(ev.Data), "\n") {
		if _, err := fmt.Fprintf(w, "data: %s\n", line); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// RollingWindow keeps a bounded overlap tail of earlier content. Add returns a
// combined view of the retained tail plus the new chunk, then retains only the
// last maxWindow bytes. Memory is O(maxWindow); the detection horizon is
// maxWindow bytes across chunk boundaries.
type RollingWindow struct {
	maxWindow int
	tail      []byte
}

// NewRollingWindow creates a window retaining up to maxWindow overlap bytes.
func NewRollingWindow(maxWindow int) *RollingWindow {
	if maxWindow < 0 {
		maxWindow = 0
	}
	return &RollingWindow{maxWindow: maxWindow}
}

// Add appends chunk and returns tail+chunk for inspection.
func (w *RollingWindow) Add(chunk []byte) []byte {
	if w == nil {
		return append([]byte(nil), chunk...)
	}
	if w.maxWindow == 0 {
		return append([]byte(nil), chunk...)
	}
	combined := make([]byte, 0, len(w.tail)+len(chunk))
	combined = append(combined, w.tail...)
	combined = append(combined, chunk...)
	if len(combined) > w.maxWindow {
		tail := append([]byte(nil), combined[len(combined)-w.maxWindow:]...)
		w.tail = tail
	} else {
		w.tail = append([]byte(nil), combined...)
	}
	return combined
}

// TailLen reports retained overlap bytes (useful for tests and diagnostics).
func (w *RollingWindow) TailLen() int {
	if w == nil {
		return 0
	}
	return len(w.tail)
}
