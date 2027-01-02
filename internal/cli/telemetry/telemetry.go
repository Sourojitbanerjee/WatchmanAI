// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package telemetry implements the `watchman telemetry` CLI commands.
package telemetry

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

// Cmd returns the "watchman telemetry" command group.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "telemetry",
		Short: "Inspect telemetry metrics and exporter configuration",
	}
	cmd.AddCommand(statusCmd())
	return cmd
}

type exporterStatus struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Enabled bool   `json:"enabled"`
	Target  string `json:"target,omitempty"`
	Auth    string `json:"auth,omitempty"`
}

type telemetryStatus struct {
	MetricsListen       string           `json:"metrics_listen,omitempty"`
	MetricsLoopbackOnly bool             `json:"metrics_loopback_only"`
	MetricsAuthRequired bool             `json:"metrics_auth_required"`
	AllowRemoteMetrics  bool             `json:"metrics_allow_remote"`
	LogLevel            string           `json:"log_level"`
	QueueSize           int              `json:"queue_size"`
	MaxRetries          int              `json:"max_retries"`
	MinEmitLevel        string           `json:"min_emit_level"`
	Exporters           []exporterStatus `json:"exporters"`
}

func statusCmd() *cobra.Command {
	var configFile string
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show metrics binding and configured telemetry exporters (offline)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(configFile)
			if err != nil {
				return err
			}
			status := telemetryStatus{
				MetricsListen:       cfg.MetricsListen,
				MetricsLoopbackOnly: isLoopbackListen(cfg.MetricsListen),
				MetricsAuthRequired: cfg.MetricsTokenFile != "",
				AllowRemoteMetrics:  cfg.MetricsAllowRemote,
				LogLevel:            cfg.Logging.Level,
				QueueSize:           cfg.Emit.QueueSize,
				MaxRetries:          cfg.Emit.MaxRetries,
				MinEmitLevel:        cfg.Emit.MinLevel,
				Exporters:           []exporterStatus{},
			}
			add := func(name, kind, target, auth string, enabled bool) {
				status.Exporters = append(status.Exporters, exporterStatus{Name: name, Type: kind, Target: target, Auth: auth, Enabled: enabled})
			}
			add("webhook", "webhook", maskURL(cfg.Emit.Webhook.URL), authOf(cfg.Emit.Webhook.TokenFile), cfg.Emit.Webhook.Enabled)
			add("syslog", "syslog", cfg.Emit.Syslog.Address, "none", cfg.Emit.Syslog.Enabled)
			add("splunk", "splunk", maskURL(cfg.Emit.Splunk.URL), authOf(cfg.Emit.Splunk.TokenFile), cfg.Emit.Splunk.Enabled)
			add("elastic", "elastic", maskURL(cfg.Emit.Elastic.URL), authOf(cfg.Emit.Elastic.TokenFile), cfg.Emit.Elastic.Enabled)
			add("otlp", "otlp", maskURL(cfg.Emit.OTLP.Endpoint), authOf(cfg.Emit.OTLP.TokenFile), cfg.Emit.OTLP.Enabled)

			if jsonOut {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(status); err != nil {
					return err
				}
				_, err := io.Copy(cmd.OutOrStdout(), &buf)
				return err
			}
			if status.MetricsListen == "" {
				cmd.Println("Metrics endpoint: disabled")
			} else {
				cmd.Printf("Metrics endpoint: %s (loopback_only=%v auth_required=%v allow_remote=%v)\n",
					status.MetricsListen, status.MetricsLoopbackOnly, status.MetricsAuthRequired, status.AllowRemoteMetrics)
			}
			cmd.Printf("Queue: %d max_retries=%d min_level=%s log_level=%s\n",
				status.QueueSize, status.MaxRetries, status.MinEmitLevel, status.LogLevel)
			if len(status.Exporters) == 0 {
				cmd.Println("No telemetry exporters configured.")
				return nil
			}
			for _, e := range status.Exporters {
				cmd.Printf("- %s type=%s enabled=%v target=%s auth=%s\n", e.Name, e.Type, e.Enabled, e.Target, e.Auth)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "Watchman config file path")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON report")
	return cmd
}

func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		if disc, err := cliutil.DiscoverConfigPathStrict(); err == nil && disc != "" {
			path = disc
		}
	}
	cfg, err := cliutil.LoadConfigOrDefault(path)
	if err != nil {
		return nil, cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	return cfg, nil
}

func authOf(tokenFile string) string {
	if tokenFile == "" {
		return "none"
	}
	return "token_file"
}

func maskURL(raw string) string {
	if raw == "" {
		return ""
	}
	// Never print query strings: they may embed deployment identifiers.
	if idx := indexAny(raw, "?#"); idx >= 0 {
		return raw[:idx]
	}
	return raw
}

func indexAny(s, chars string) int {
	for i, r := range s {
		for _, c := range chars {
			if r == c {
				return i
			}
		}
	}
	return -1
}

func isLoopbackListen(listen string) bool {
	trimmed := strings.TrimSpace(listen)
	if trimmed == "" {
		return true
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil || !isValidPort(port) {
		return false
	}
	return isLoopbackHost(host)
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
