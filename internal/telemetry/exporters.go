// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/network"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

// Exporter types.
const (
	ExporterWebhook = "webhook"
	ExporterSyslog  = "syslog"
	ExporterSplunk  = "splunk"
	ExporterElastic = "elastic"
)

// ExporterConfig configures one telemetry exporter.
type ExporterConfig struct {
	Name          string
	Type          string
	Endpoint      *remote.Endpoint
	Token         string
	Index         string
	Source        string
	Sourcetype    string
	SyslogNetwork string
	SyslogAddress string
	SyslogTag     string
	SyslogTLS     bool
	SyslogCA      *x509.CertPool
	Timeout       time.Duration
}

// Exporter delivers one sanitized event to an external system.
type Exporter interface {
	Name() string
	Export(ctx context.Context, ev Event) error
	Close() error
}

// NewExporter builds an exporter for cfg.Type.
func NewExporter(cfg ExporterConfig) (Exporter, error) {
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		return nil, fmt.Errorf("telemetry exporter: name is required")
	}
	switch cfg.Type {
	case ExporterWebhook, ExporterSplunk, ExporterElastic, ExporterOTLP:
		if cfg.Endpoint == nil {
			return nil, fmt.Errorf("telemetry exporter %q: endpoint is required", name)
		}
		return &httpExporter{name: name, kind: cfg.Type, endpoint: cfg.Endpoint, token: cfg.Token,
			index: cfg.Index, source: cfg.Source, sourcetype: cfg.Sourcetype}, nil
	case ExporterSyslog:
		return newSyslogExporter(cfg)
	default:
		return nil, fmt.Errorf("telemetry exporter %q: unsupported type %q", name, cfg.Type)
	}
}

type httpExporter struct {
	name       string
	kind       string
	endpoint   *remote.Endpoint
	token      string
	index      string
	source     string
	sourcetype string
}

func (e *httpExporter) Name() string { return e.name }

func (e *httpExporter) Export(ctx context.Context, ev Event) error {
	body, err := e.payload(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint.URL().String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "watchman-telemetry/1")
	switch e.kind {
	case ExporterSplunk:
		req.Header.Set("Authorization", "Splunk "+e.token)
	case ExporterElastic:
		req.Header.Set("Content-Type", "application/x-ndjson")
		if e.token != "" {
			req.Header.Set("Authorization", "Bearer "+e.token)
		}
	default:
		if e.token != "" {
			req.Header.Set("Authorization", "Bearer "+e.token)
		}
	}
	resp, err := e.endpoint.Client().Do(req)
	if err != nil {
		return fmt.Errorf("telemetry exporter %q: %w", e.name, sanitizeErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("telemetry exporter %q: remote returned HTTP %d", e.name, resp.StatusCode)
	}
	if e.kind == ExporterElastic && bytes.Contains(raw, []byte(`"errors":true`)) {
		return fmt.Errorf("telemetry exporter %q: bulk response reported item errors", e.name)
	}
	return nil
}

func (e *httpExporter) payload(ev Event) ([]byte, error) {
	switch e.kind {
	case ExporterSplunk:
		doc := map[string]any{
			"time":       time.Now().Unix(),
			"host":       "watchman",
			"source":     firstNonEmpty(e.source, "watchman"),
			"sourcetype": firstNonEmpty(e.sourcetype, "watchman:telemetry"),
			"event":      ev,
		}
		if e.index != "" {
			doc["index"] = e.index
		}
		return json.Marshal(doc)
	case ExporterElastic:
		action := map[string]any{"index": map[string]string{"_index": firstNonEmpty(e.index, "watchman-telemetry")}}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(action); err != nil {
			return nil, err
		}
		if err := enc.Encode(ev); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case ExporterOTLP:
		return MarshalOTLPLogsPayload(e.source, ev)
	default:
		return ev.MarshalJSON()
	}
}

func (e *httpExporter) Close() error {
	if e.endpoint != nil && e.endpoint.Client() != nil {
		e.endpoint.Client().CloseIdleConnections()
	}
	return nil
}

type syslogExporter struct {
	name    string
	network string
	address string
	tag     string
	useTLS  bool
	ca      *x509.CertPool
	timeout time.Duration
}

func newSyslogExporter(cfg ExporterConfig) (Exporter, error) {
	network := strings.ToLower(strings.TrimSpace(cfg.SyslogNetwork))
	if network == "" {
		network = "udp"
	}
	switch network {
	case "udp", "tcp":
	case "tls":
		network = "tcp"
		cfg.SyslogTLS = true
	default:
		return nil, fmt.Errorf("telemetry exporter %q: syslog network must be udp, tcp, or tls", cfg.Name)
	}
	if strings.TrimSpace(cfg.SyslogAddress) == "" {
		return nil, fmt.Errorf("telemetry exporter %q: syslog address is required", cfg.Name)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &syslogExporter{
		name:    cfg.Name,
		network: network,
		address: cfg.SyslogAddress,
		tag:     firstNonEmpty(cfg.SyslogTag, "watchman"),
		useTLS:  cfg.SyslogTLS,
		ca:      cfg.SyslogCA,
		timeout: timeout,
	}, nil
}

func (e *syslogExporter) Name() string { return e.name }

func (e *syslogExporter) Export(ctx context.Context, ev Event) error {
	line := e.format(ev)
	addr := e.address
	if !strings.Contains(addr, ":") {
		addr += ":514"
	}
	// Syslog destinations are operator-configured control-plane endpoints, so
	// private networks are permitted; non-overridable metadata/link-local/
	// multicast/unspecified/zone addresses remain blocked and every dial is
	// pinned to a validated address.
	pinned := network.NewPinnedDialer(network.NewResolver(network.ResolverConfig{
		Resolver: net.DefaultResolver,
		Timeout:  e.timeout,
		Policy:   &network.AddressPolicy{AllowPrivate: true},
	}))
	pinned.Timeout = e.timeout
	var conn net.Conn
	var err error
	dialNet := e.network
	if e.useTLS {
		dialNet = "tcp"
	}
	conn, err = pinned.DialContext(ctx, dialNet, addr)
	if err != nil {
		return fmt.Errorf("telemetry exporter %q: dial syslog: %w", e.name, sanitizeErr(err))
	}
	if e.useTLS {
		host, _, _ := net.SplitHostPort(addr)
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: e.ca}
		tlsConn := tls.Client(conn, tlsCfg)
		handshakeCtx, cancel := context.WithTimeout(ctx, e.timeout)
		err = tlsConn.HandshakeContext(handshakeCtx)
		cancel()
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("telemetry exporter %q: tls syslog handshake: %w", e.name, sanitizeErr(err))
		}
		conn = tlsConn
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(e.timeout))
	if _, err := io.WriteString(conn, line); err != nil {
		return fmt.Errorf("telemetry exporter %q: write syslog: %w", e.name, sanitizeErr(err))
	}
	return nil
}

func (e *syslogExporter) format(ev Event) string {
	severity := 6 // informational
	switch ev.Level {
	case LevelWarn:
		severity = 4
	case LevelError:
		severity = 3
	case LevelDebug:
		severity = 7
	}
	pri := 8 + severity // facility: user
	payload, err := ev.MarshalJSON()
	if err != nil {
		payload = []byte(`{"event":"telemetry_encode_error"}`)
	}
	return fmt.Sprintf("<%d>1 %s watchman %s - %s - %s\n", pri,
		firstNonEmpty(ev.Timestamp, time.Now().UTC().Format(time.RFC3339Nano)),
		e.tag, ev.Category, string(payload))
}

func (e *syslogExporter) Close() error { return nil }

func sanitizeErr(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(redact.SanitizeLogString(err.Error()))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
