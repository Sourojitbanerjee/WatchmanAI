// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"errors"
	"io"
	"time"
)

// ErrResponseTimeout reports that no upstream message arrived before the deadline.
var ErrResponseTimeout = errors.New("mcp transport: upstream response timeout")

// ReadResult carries a message read outcome from an inner MessageReader.
type ReadResult struct {
	Msg []byte
	Err error
}

// TimeoutReader enforces a per-ReadMessage deadline without spawning duplicate concurrent reads.
type TimeoutReader struct {
	inner    MessageReader
	timeout  time.Duration
	inflight chan ReadResult
}

// NewTimeoutReader wraps inner with a per-call timeout (<= 0 disables timeout).
func NewTimeoutReader(inner MessageReader, timeout time.Duration) *TimeoutReader {
	return &TimeoutReader{inner: inner, timeout: timeout}
}

// ReadMessage waits at most tr.timeout for inner.ReadMessage to return.
func (tr *TimeoutReader) ReadMessage() ([]byte, error) {
	if tr.timeout <= 0 {
		return tr.inner.ReadMessage()
	}
	ch := tr.inflight
	if ch == nil {
		ch = make(chan ReadResult, 1)
		go func() {
			msg, err := tr.inner.ReadMessage()
			ch <- ReadResult{Msg: msg, Err: err}
		}()
	}
	tr.inflight = nil

	timer := time.NewTimer(tr.timeout)
	defer timer.Stop()

	select {
	case r := <-ch:
		return r.Msg, r.Err
	case <-timer.C:
		tr.inflight = ch
		return nil, ErrResponseTimeout
	}
}

// Close closes the underlying reader when it implements io.Closer.
func (tr *TimeoutReader) Close() error {
	if c, ok := tr.inner.(io.Closer); ok {
		return c.Close()
	}
	return nil
}
