// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package responseencoding

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"
)

func TestDecodeRequestBodyFailsClosedOnAmbiguityAndBombs(t *testing.T) {
	t.Parallel()
	// Stacked / mixed identity + compression.
	if _, err := DecodeRequestBody([]string{"gzip, gzip"}, []byte("x"), 64); err == nil {
		t.Fatal("stacked encoding accepted")
	}
	if _, err := DecodeRequestBody([]string{"identity, gzip"}, []byte("x"), 64); err == nil {
		t.Fatal("mixed identity+compression accepted")
	}
	if _, err := DecodeRequestBody([]string{"br"}, []byte("x"), 64); err == nil {
		t.Fatal("unsupported encoding accepted")
	}
	if _, err := DecodeRequestBody([]string{"identity", "identity"}, []byte("x"), 64); err == nil {
		t.Fatal("duplicate identity accepted")
	}
	// Gzip bomb must not exceed the inspection bound.
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write(bytes.Repeat([]byte("A"), 4096))
	_ = zw.Close()
	if out, err := DecodeRequestBody([]string{"gzip"}, compressed.Bytes(), 128); err == nil {
		t.Fatalf("gzip bomb exceeded bound and returned %d bytes", len(out))
	}
	// Valid compressed input within bound decodes.
	var okBuf bytes.Buffer
	zw2 := gzip.NewWriter(&okBuf)
	_, _ = zw2.Write([]byte("hello"))
	_ = zw2.Close()
	if out, err := DecodeRequestBody([]string{"gzip"}, okBuf.Bytes(), 128); err != nil || string(out) != "hello" {
		t.Fatalf("valid gzip decode failed: out=%q err=%v", out, err)
	}
}

func TestHasNonIdentityContentEncodingHandlesDuplicates(t *testing.T) {
	t.Parallel()
	h := http.Header{}
	h.Add("Content-Encoding", "identity")
	h.Add("Content-Encoding", "gzip")
	if !HasNonIdentityContentEncoding(h) {
		t.Fatal("expected non-identity detection for duplicate header lines")
	}
	h2 := http.Header{"Content-Encoding": []string{"IDENTITY"}}
	if HasNonIdentityContentEncoding(h2) {
		t.Fatal("identity reported as non-identity")
	}
}

func FuzzDecodeRequestBody(f *testing.F) {
	f.Add([]byte("plain body"), []byte("identity"))
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00}, []byte("gzip"))
	f.Fuzz(func(t *testing.T, data []byte, coding []byte) {
		if len(data) > 8192 || len(coding) > 64 {
			return
		}
		_ = strings.TrimSpace(string(coding))
		_, _ = DecodeRequestBody([]string{string(coding)}, data, 4096)
	})
}
