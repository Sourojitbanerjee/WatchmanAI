// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestCopyBoundedAndErrorOrigin(t *testing.T) {
	t.Parallel()

	var dst bytes.Buffer
	n, err := CopyBounded(&dst, strings.NewReader("hello"), 10)
	if err != nil || n != 5 || dst.String() != "hello" {
		t.Fatalf("CopyBounded failed: n=%d err=%v out=%q", n, err, dst.String())
	}

	dst.Reset()
	if _, err := CopyBounded(&dst, strings.NewReader("0123456789ABCDEF"), 8); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded, got %v", err)
	}

	// Write failure attributes to client cancellation, never upstream incomplete.
	_, wErr := Copy(failWriter{}, strings.NewReader("data"))
	if Reason(context.Background(), wErr) != Cancelled {
		t.Fatalf("expected Cancelled on client write failure, got %q", Reason(context.Background(), wErr))
	}
}
