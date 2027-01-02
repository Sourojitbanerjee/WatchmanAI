// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func (c *Config) validateTelemetry() error {
	if c.Emit.QueueSize < 1 || c.Emit.QueueSize > 100_000 {
		return fmt.Errorf("emit.queue_size (%d) must be in 1..100000", c.Emit.QueueSize)
	}
	if c.Emit.MaxRetries < 0 || c.Emit.MaxRetries > 10 {
		return fmt.Errorf("emit.max_retries (%d) must be in 0..10", c.Emit.MaxRetries)
	}
	switch c.Emit.MinLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("emit.min_level %q must be debug, info, warn, or error", c.Emit.MinLevel)
	}

	if c.Emit.Webhook.Enabled {
		if err := validateEmitterURL(c.Emit.Webhook.URL, "emit.webhook.url", false); err != nil {
			return err
		}
	}
	if c.Emit.Splunk.Enabled {
		if err := validateEmitterURL(c.Emit.Splunk.URL, "emit.splunk.url", false); err != nil {
			return err
		}
		if strings.TrimSpace(c.Emit.Splunk.TokenFile) == "" {
			return fmt.Errorf("emit.splunk.token_file is required when emit.splunk.enabled is true")
		}
	}
	if c.Emit.Elastic.Enabled {
		if err := validateEmitterURL(c.Emit.Elastic.URL, "emit.elastic.url", true); err != nil {
			return err
		}
	}
	if c.Emit.Syslog.Enabled {
		network := strings.ToLower(strings.TrimSpace(c.Emit.Syslog.Network))
		if network != "udp" && network != "tcp" && network != "tls" {
			return fmt.Errorf("emit.syslog.network %q must be udp, tcp, or tls", c.Emit.Syslog.Network)
		}
		if err := validateListenAddr(c.Emit.Syslog.Address, "emit.syslog.address", true); err != nil {
			return err
		}
	}
	if c.Emit.OTLP.Enabled {
		if err := validateEmitterURL(c.Emit.OTLP.Endpoint, "emit.otlp.endpoint", true); err != nil {
			return err
		}
		if c.Emit.OTLP.TimeoutSeconds < 0 || c.Emit.OTLP.TimeoutSeconds > 120 {
			return fmt.Errorf("emit.otlp.timeout_seconds (%d) must be in 0..120", c.Emit.OTLP.TimeoutSeconds)
		}
	}

	if strings.TrimSpace(c.MetricsListen) == "" {
		if strings.TrimSpace(c.MetricsTokenFile) != "" {
			return fmt.Errorf("metrics_token_file requires metrics_listen")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(c.MetricsListen)
	if err != nil || !isValidPort(port) {
		return fmt.Errorf("metrics_listen %q must be host:port", c.MetricsListen)
	}
	hasCert := strings.TrimSpace(c.MetricsTLSCertFile) != ""
	hasKey := strings.TrimSpace(c.MetricsTLSKeyFile) != ""
	if hasCert != hasKey {
		return fmt.Errorf("metrics_tls_cert_file and metrics_tls_key_file must both be set together")
	}
	if strings.TrimSpace(c.MetricsTLSClientCAFile) != "" && !hasCert {
		return fmt.Errorf("metrics_tls_client_ca_file requires metrics_tls_cert_file and metrics_tls_key_file")
	}
	if isLoopbackHost(host) {
		return nil
	}
	if strings.TrimSpace(c.MetricsTokenFile) == "" {
		return fmt.Errorf("metrics_listen %q is not loopback and requires metrics_token_file", c.MetricsListen)
	}
	if !c.MetricsAllowRemote {
		return fmt.Errorf("metrics_listen %q requires metrics_allow_remote: true for non-loopback binding", c.MetricsListen)
	}
	if !hasCert && !c.MetricsAllowPlaintextRemote {
		return fmt.Errorf("metrics_listen %q is not loopback and requires TLS (metrics_tls_cert_file/metrics_tls_key_file) or metrics_allow_plaintext_remote: true", c.MetricsListen)
	}
	return nil
}

func validateEmitterURL(raw, field string, allowHTTP bool) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("%s %q must be a valid URL", field, raw)
	}
	if parsed.User != nil {
		return fmt.Errorf("%s must not embed credentials", field)
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		// Insecure transport is permitted only for loopback test receivers.
		if allowHTTP && isLoopbackHost(parsed.Hostname()) {
			return nil
		}
		return fmt.Errorf("%s must use https (plain http is allowed only for loopback receivers with an explicit local deployment)", field)
	default:
		return fmt.Errorf("%s scheme %q is not supported", field, parsed.Scheme)
	}
}

func isValidPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	if len(port) > 1 && port[0] == '0' {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 0 && n <= 65535
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
