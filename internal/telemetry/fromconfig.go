// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/remote"
)

// FromConfig builds Telemetry from validated configuration. It returns a
// disabled (nil-metrics) instance when no listener and no exporter is
// configured, so callers can wire it unconditionally.
func FromConfig(cfg *config.Config) (*Telemetry, error) {
	if cfg == nil {
		return nil, nil
	}
	var exporters []ExporterConfig

	if cfg.Emit.Webhook.Enabled {
		exp, err := buildHTTPExporter("webhook", ExporterWebhook, cfg.Emit.Webhook.URL, cfg.Emit.Webhook.TokenFile, cfg.Emit.Webhook.CAFile, "", "", "", true, 10*time.Second)
		if err != nil {
			return nil, err
		}
		exporters = append(exporters, exp)
	}
	if cfg.Emit.Splunk.Enabled {
		exp, err := buildHTTPExporter("splunk", ExporterSplunk, cfg.Emit.Splunk.URL, cfg.Emit.Splunk.TokenFile, cfg.Emit.Splunk.CAFile,
			cfg.Emit.Splunk.Index, cfg.Emit.Splunk.Source, cfg.Emit.Splunk.Sourcetype, true, 10*time.Second)
		if err != nil {
			return nil, err
		}
		exporters = append(exporters, exp)
	}
	if cfg.Emit.Elastic.Enabled {
		exp, err := buildHTTPExporter("elastic", ExporterElastic, cfg.Emit.Elastic.URL, cfg.Emit.Elastic.TokenFile, cfg.Emit.Elastic.CAFile,
			cfg.Emit.Elastic.Index, "", "", true, 10*time.Second)
		if err != nil {
			return nil, err
		}
		exporters = append(exporters, exp)
	}
	if cfg.Emit.OTLP.Enabled {
		timeout := time.Duration(cfg.Emit.OTLP.TimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		exp, err := buildHTTPExporter("otlp", ExporterOTLP, cfg.Emit.OTLP.Endpoint, cfg.Emit.OTLP.TokenFile, cfg.Emit.OTLP.CAFile,
			"", firstNonEmpty(cfg.Emit.OTLP.ServiceName, "watchman"), "", cfg.Emit.OTLP.AllowPrivateNetworks, timeout)
		if err != nil {
			return nil, err
		}
		exporters = append(exporters, exp)
	}
	if cfg.Emit.Syslog.Enabled {
		pool, err := remote.LoadCAFile(cfg.Emit.Syslog.CAFile)
		if err != nil {
			return nil, fmt.Errorf("emit.syslog.ca_file: %w", err)
		}
		exporters = append(exporters, ExporterConfig{
			Name:          "syslog",
			Type:          ExporterSyslog,
			SyslogNetwork: cfg.Emit.Syslog.Network,
			SyslogAddress: cfg.Emit.Syslog.Address,
			SyslogTag:     cfg.Emit.Syslog.Tag,
			SyslogTLS:     cfg.Emit.Syslog.TLS || strings.EqualFold(cfg.Emit.Syslog.Network, "tls"),
			SyslogCA:      pool,
		})
	}

	if strings.TrimSpace(cfg.MetricsListen) == "" && len(exporters) == 0 {
		return nil, nil
	}

	token, err := remote.LoadBearerToken(cfg.MetricsTokenFile)
	if err != nil {
		return nil, fmt.Errorf("metrics_token_file: %w", err)
	}
	maxConns := cfg.RuntimeLimits.MaxConcurrentConnections
	if maxConns <= 0 || maxConns > defaultMetricsMaxConns {
		maxConns = defaultMetricsMaxConns
	}
	return New(Options{
		MetricsListen:        cfg.MetricsListen,
		MetricsToken:         token,
		AllowRemote:          cfg.MetricsAllowRemote,
		AllowPlaintextRemote: cfg.MetricsAllowPlaintextRemote,
		TLSCertFile:          cfg.MetricsTLSCertFile,
		TLSKeyFile:           cfg.MetricsTLSKeyFile,
		TLSClientCAFile:      cfg.MetricsTLSClientCAFile,
		MaxConnections:       maxConns,
		Exporters:            exporters,
		QueueSize:            cfg.Emit.QueueSize,
		MaxRetries:           cfg.Emit.MaxRetries,
		MinLevel:             cfg.Emit.MinLevel,
	})
}

func buildHTTPExporter(name, kind, url, tokenFile, caFile, index, source, sourcetype string, allowPrivate bool, timeout time.Duration) (ExporterConfig, error) {
	token, err := remote.LoadBearerToken(tokenFile)
	if err != nil {
		return ExporterConfig{}, fmt.Errorf("emit.%s.token_file: %w", name, err)
	}
	pool, err := loadOptionalCA(caFile)
	if err != nil {
		return ExporterConfig{}, fmt.Errorf("emit.%s.ca_file: %w", name, err)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ep, err := remote.NewEndpoint(remote.EndpointConfig{
		URL:                  url,
		AllowInsecureHTTP:    isLoopbackURL(url),
		AllowPrivateNetworks: allowPrivate,
		Timeout:              timeout,
		RootCAs:              pool,
	})
	if err != nil {
		return ExporterConfig{}, fmt.Errorf("emit.%s: %w", name, err)
	}
	return ExporterConfig{
		Name:       name,
		Type:       kind,
		Endpoint:   ep,
		Token:      token,
		Index:      index,
		Source:     source,
		Sourcetype: sourcetype,
	}, nil
}

func loadOptionalCA(path string) (*x509.CertPool, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	return remote.LoadCAFile(path)
}

func isLoopbackURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(parsed.Scheme, "http") || parsed.User != nil || parsed.Host == "" {
		return false
	}
	return isLoopbackHost(parsed.Hostname())
}
