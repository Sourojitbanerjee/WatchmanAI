// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package httpstream provides bounded HTTP response copying and error-origin
// classification (client cancellation vs incomplete upstream read).
package httpstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
)

const (
	Incomplete = "incomplete"
	Cancelled  = "stream_cancelled"
)

// ErrLimitExceeded is returned when a streamed body exceeds the configured cap.
var ErrLimitExceeded = errors.New("httpstream: response body size limit exceeded")

type clientWriteError struct{ error }

func (e clientWriteError) Unwrap() error { return e.error }

// Writer tags downstream write errors so they cannot be attributed to upstream.
type Writer struct{ io.Writer }

func (w Writer) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		err = clientWriteError{err}
	}
	return n, err
}

// Copy streams r to w while distinguishing downstream write failures.
func Copy(w io.Writer, r io.Reader) (int64, error) {
	return io.Copy(Writer{w}, r)
}

const defaultMaxCopyBytes int64 = 10 * 1024 * 1024

// CopyBounded streams up to maxBytes from r into w. If r produces more than
// maxBytes, it stops immediately and returns ErrLimitExceeded.
// When maxBytes <= 0, a safe default cap (10 MiB) is enforced.
func CopyBounded(w io.Writer, r io.Reader, maxBytes int64) (int64, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxCopyBytes
	}
	limited := io.LimitReader(r, maxBytes+1)
	written, err := Copy(w, limited)
	if err != nil {
		return written, err
	}
	if written > maxBytes {
		return written, fmt.Errorf("%w (%d bytes)", ErrLimitExceeded, maxBytes)
	}
	return written, nil
}

// Reason classifies whether a streaming error occurred due to client go-away
// cancellation or an incomplete upstream read.
func Reason(ctx context.Context, err error) string {
	var writeErr clientWriteError
	if (ctx != nil && errors.Is(ctx.Err(), context.Canceled)) || errors.As(err, &writeErr) {
		return Cancelled
	}
	return Incomplete
}

// Abort terminates an active HTTP server stream when response corruption occurs mid-body.
func Abort(ctx context.Context, err error) error {
	if err != nil && ctx != nil && ctx.Value(http.ServerContextKey) != nil {
		panic(http.ErrAbortHandler)
	}
	return err
}
