// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package responseencoding handles safe HTTP Content-Encoding negotiation and
// bounded decoding before Watchman inspects payloads.
package responseencoding

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

var (
	// ErrUnsupportedContentCoding indicates an unrecognized/unbounded coding (e.g. br, zstd).
	ErrUnsupportedContentCoding = errors.New("unsupported content coding")
	// ErrStackedContentCoding indicates multiple content codings stacked together.
	ErrStackedContentCoding = errors.New("stacked content coding")
)

// RequestIdentity sets Accept-Encoding: identity to prevent upstream compression
// and prevent net/http from transparently hiding raw Content-Encoding headers.
func RequestIdentity(header http.Header) {
	if header != nil {
		header.Set("Accept-Encoding", "identity")
	}
}

// HasNonIdentityContentEncoding reports whether Content-Encoding specifies any
// coding other than identity.
func HasNonIdentityContentEncoding(header http.Header) bool {
	if header == nil {
		return false
	}
	return len(nonIdentityCodings(header.Values("Content-Encoding"))) > 0
}

// DecodeResponse unwraps a single gzip/x-gzip/deflate response body in-place,
// failing closed on stacked, partial, or unsupported encodings.
func DecodeResponse(resp *http.Response) error {
	if resp == nil || resp.Body == nil {
		return nil
	}
	values := resp.Header.Values("Content-Encoding")
	codings := nonIdentityCodings(values)
	if len(codings) == 0 {
		if hasMultipleIdentityTokens(values) {
			return ErrStackedContentCoding
		}
		return nil
	}
	if resp.StatusCode == http.StatusPartialContent {
		return errors.New("cannot decode partial 206 response without invalidating Content-Range")
	}
	if len(codings) > 1 || hasMixedIdentityAndCompression(values) {
		return fmt.Errorf("%w: %s", ErrStackedContentCoding, strings.Join(codings, ", "))
	}
	decoded, err := newDecoder(codings[0], resp.Body)
	if err != nil {
		_ = resp.Body.Close()
		return err
	}
	resp.Body = &decodedReadCloser{decoded: decoded, original: resp.Body}
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.Header.Del("Content-MD5")
	resp.Header.Del("Digest")
	resp.Header.Del("ETag")
	resp.ContentLength = -1
	resp.Uncompressed = true
	return nil
}

// DecodeRequestBody decodes bounded gzip/x-gzip/deflate request bodies up to maxBytes.
func DecodeRequestBody(values []string, raw []byte, maxBytes int64) ([]byte, error) {
	codings := nonIdentityCodings(values)
	if len(codings) == 0 {
		if hasMultipleIdentityTokens(values) {
			return nil, ErrStackedContentCoding
		}
		return raw, nil
	}
	if len(codings) > 1 || hasMixedIdentityAndCompression(values) {
		return nil, fmt.Errorf("%w: %s", ErrStackedContentCoding, strings.Join(codings, ", "))
	}
	dec, err := newDecoder(codings[0], io.NopCloser(bytes.NewReader(raw)))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	if maxBytes <= 0 {
		maxBytes = 5 * 1024 * 1024
	}
	out, err := io.ReadAll(io.LimitReader(dec, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("decode %s body: %w", codings[0], err)
	}
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("decoded %s body exceeds %d byte inspection limit", codings[0], maxBytes)
	}
	return out, nil
}

func newDecoder(coding string, r io.Reader) (io.ReadCloser, error) {
	switch coding {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open gzip stream: %w", err)
		}
		return gr, nil
	case "deflate":
		zr, err := zlib.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open deflate stream: %w", err)
		}
		return zr, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedContentCoding, coding)
	}
}

type decodedReadCloser struct {
	decoded  io.ReadCloser
	original io.Closer
}

func (d *decodedReadCloser) Read(p []byte) (int, error) {
	return d.decoded.Read(p)
}

func (d *decodedReadCloser) Close() error {
	err1 := d.decoded.Close()
	err2 := d.original.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

func nonIdentityCodings(values []string) []string {
	var out []string
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" || t == "identity" {
				continue
			}
			out = append(out, t)
		}
	}
	return out
}

func hasMixedIdentityAndCompression(values []string) bool {
	hasID := false
	hasComp := false
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "identity" {
				hasID = true
			} else if t != "" {
				hasComp = true
			}
		}
	}
	return hasID && hasComp
}

func hasMultipleIdentityTokens(values []string) bool {
	count := 0
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			if strings.ToLower(strings.TrimSpace(tok)) == "identity" {
				count++
			}
		}
	}
	return count > 1
}
