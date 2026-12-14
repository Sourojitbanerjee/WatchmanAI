// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

// Supported sink types.
const (
	TypeHTTPS       = "https"
	TypeWebhook     = "webhook"
	TypeObjectStore = "object_store"
)

// HTTPSinkConfig configures one HTTP, webhook, or object-storage evidence sink.
type HTTPSinkConfig struct {
	Name            string
	Type            string
	Endpoint        *Endpoint
	BearerToken     string
	AWS             *AWSConfig
	RequireAck      bool
	MaxRequestBytes int64
	UserAgent       string
}

// HTTPSink forwards evidence records over authenticated HTTPS.
type HTTPSink struct {
	name       string
	kind       string
	endpoint   *Endpoint
	token      string
	aws        *AWSConfig
	requireAck bool
	maxRequest int64
	userAgent  string
}

// NewHTTPSink validates cfg and constructs an HTTPS evidence sink.
func NewHTTPSink(cfg HTTPSinkConfig) (*HTTPSink, error) {
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		return nil, fmt.Errorf("evidence sink: sink name is required")
	}
	switch cfg.Type {
	case TypeHTTPS, TypeWebhook, TypeObjectStore:
	case "":
		return nil, fmt.Errorf("evidence sink: sink %q type is required", name)
	default:
		return nil, fmt.Errorf("evidence sink: sink %q has unsupported type %q", name, cfg.Type)
	}
	if cfg.Endpoint == nil {
		return nil, fmt.Errorf("evidence sink: sink %q requires an endpoint", name)
	}
	if cfg.BearerToken != "" && cfg.AWS != nil {
		return nil, fmt.Errorf("evidence sink: sink %q must use one authentication mode", name)
	}
	if cfg.Type == TypeWebhook && cfg.AWS != nil {
		return nil, fmt.Errorf("evidence sink: webhook sink %q cannot use AWS SigV4", name)
	}
	if cfg.Type == TypeObjectStore && cfg.BearerToken == "" && cfg.AWS == nil {
		return nil, fmt.Errorf("evidence sink: object_store sink %q requires bearer or aws_sigv4 authentication", name)
	}
	maxReq := cfg.MaxRequestBytes
	if maxReq <= 0 {
		maxReq = 1024 * 1024
	}
	if maxReq > 16*1024*1024 {
		return nil, fmt.Errorf("evidence sink: sink %q max_request_bytes exceeds 16 MiB", name)
	}
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = "watchman-evidence-forwarder/1"
	}
	var awsCopy *AWSConfig
	if cfg.AWS != nil {
		clone := *cfg.AWS
		if err := clone.validate(); err != nil {
			return nil, err
		}
		awsCopy = &clone
	}
	return &HTTPSink{
		name:       name,
		kind:       cfg.Type,
		endpoint:   cfg.Endpoint,
		token:      cfg.BearerToken,
		aws:        awsCopy,
		requireAck: cfg.RequireAck,
		maxRequest: maxReq,
		userAgent:  ua,
	}, nil
}

// Name returns the operator-configured sink identifier.
func (s *HTTPSink) Name() string { return s.name }

// Type returns the sink transport type.
func (s *HTTPSink) Type() string { return s.kind }

// Deliver sends one record. A 2xx response is accepted only as an
// acknowledgement when RequireAck is set; otherwise the acknowledgement carries
// Verified=false and is never treated as cryptographic proof of preservation.
func (s *HTTPSink) Deliver(ctx context.Context, rec sink.Record) (sink.Ack, error) {
	if s == nil || s.endpoint == nil {
		return sink.Ack{}, sink.ErrClosed
	}
	if err := rec.Validate(); err != nil {
		return sink.Ack{}, err
	}
	body, err := rec.CanonicalBytes()
	if err != nil {
		return sink.Ack{}, err
	}
	if int64(len(body)) > s.maxRequest {
		return sink.Ack{}, fmt.Errorf("%w: %d bytes (limit %d)", sink.ErrRecordTooLarge, len(body), s.maxRequest)
	}

	reqURL := s.endpoint.URL()
	method := http.MethodPost
	if s.kind == TypeObjectStore {
		method = http.MethodPut
		reqURL.Path = strings.TrimSuffix(reqURL.Path, "/") + "/" + objectKey(rec)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL.String(), bytes.NewReader(body))
	if err != nil {
		return sink.Ack{}, fmt.Errorf("evidence sink %q: build request: %w", s.name, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", s.userAgent)
	req.Header.Set("Idempotency-Key", rec.IdempotencyKey(s.name))
	req.Header.Set("X-Watchman-Sink", s.name)
	req.Header.Set("X-Watchman-Event", rec.Kind)
	if digest, derr := rec.Digest(); derr == nil {
		req.Header.Set("X-Watchman-Record-Digest", digest)
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	if s.aws != nil {
		if err := signV4(req, body, *s.aws, time.Now()); err != nil {
			return sink.Ack{}, fmt.Errorf("evidence sink %q: sign request: %w", s.name, err)
		}
	}

	client := s.endpoint.Client()
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return sink.Ack{}, fmt.Errorf("evidence sink %q: %w", s.name, sanitizeTransportError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, s.endpoint.MaxResponseBytes()+1))
	if err != nil {
		return sink.Ack{}, fmt.Errorf("evidence sink %q: read response: %w", s.name, err)
	}
	if int64(len(raw)) > s.endpoint.MaxResponseBytes() {
		return sink.Ack{}, fmt.Errorf("evidence sink %q: response exceeds %d bytes", s.name, s.endpoint.MaxResponseBytes())
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return sink.Ack{}, fmt.Errorf("evidence sink %q: remote returned HTTP %d", s.name, resp.StatusCode)
	}
	_ = start

	if !s.requireAck {
		digest, derr := rec.Digest()
		if derr != nil {
			return sink.Ack{}, derr
		}
		return sink.Ack{
			SchemaVersion:  sink.CurrentRecordSchemaVersion,
			IdempotencyKey: rec.IdempotencyKey(s.name),
			RecordDigest:   digest,
			Sequence:       rec.Sequence,
			AcceptedAt:     time.Now().UTC().Format(time.RFC3339Nano),
			Verified:       false,
		}, nil
	}

	ack, err := sink.DecodeAckStrict(raw)
	if err != nil {
		return sink.Ack{}, fmt.Errorf("evidence sink %q: %w", s.name, err)
	}
	if err := ack.ValidateFor(rec, s.name); err != nil {
		return sink.Ack{}, fmt.Errorf("evidence sink %q: %w", s.name, err)
	}
	ack.Verified = true
	return ack, nil
}

// Close releases idle connections.
func (s *HTTPSink) Close() error {
	if s == nil || s.endpoint == nil || s.endpoint.Client() == nil {
		return nil
	}
	s.endpoint.Client().CloseIdleConnections()
	return nil
}

func objectKey(rec sink.Record) string {
	hash := strings.TrimPrefix(rec.ReceiptHash, "sha256:")
	if len(hash) > 64 {
		hash = hash[:64]
	}
	return fmt.Sprintf("evidence/%012d-%s.json", rec.Sequence, hash)
}

// sanitizeTransportError removes URL userinfo and query values from transport
// errors before they reach logs or delivery status reports.
func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	msg := redact.SanitizeLogString(err.Error())
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("timeout: %s", msg)
	}
	return errors.New(msg)
}
