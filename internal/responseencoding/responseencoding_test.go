// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package responseencoding

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"testing"
)

func TestDecodeResponseAndRejectStackedOrUnsupported(t *testing.T) {
	t.Parallel()

	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	_, _ = gz.Write([]byte("hello watchman"))
	_ = gz.Close()

	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Encoding": {"gzip"}},
		Body:       io.NopCloser(bytes.NewReader(compressed.Bytes())),
	}
	if err := DecodeResponse(resp); err != nil {
		t.Fatalf("DecodeResponse gzip failed: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != "hello watchman" {
		t.Fatalf("decoded = %q err=%v", got, err)
	}

	// Stacked encoding must fail closed.
	stacked := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Encoding": {"gzip, br"}},
		Body:       io.NopCloser(bytes.NewReader(compressed.Bytes())),
	}
	if err := DecodeResponse(stacked); !errors.Is(err, ErrStackedContentCoding) {
		t.Fatalf("expected ErrStackedContentCoding, got %v", err)
	}

	// Zip-bomb limit enforcement.
	if _, err := DecodeRequestBody([]string{"gzip"}, compressed.Bytes(), 5); err == nil {
		t.Fatal("expected size limit failure for small maxBytes")
	}
}
