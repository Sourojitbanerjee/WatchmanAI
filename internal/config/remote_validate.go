// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net/url"
	"strings"
)

const (
	// RemotePolicyBestEffort records locally and reports remote delivery failures.
	RemotePolicyBestEffort = "best_effort"
	// RemotePolicyFailClosed blocks protected operations when persistence cannot be met.
	RemotePolicyFailClosed = "fail_closed"

	// RemoteSinkHTTPS is a generic authenticated JSON evidence endpoint.
	RemoteSinkHTTPS = "https"
	// RemoteSinkWebhook is a generic authenticated webhook.
	RemoteSinkWebhook = "webhook"
	// RemoteSinkObjectStore is an S3-compatible object-storage destination.
	RemoteSinkObjectStore = "object_store"
)

func (c *Config) validateRemoteEvidence(warnings *[]Warning) error {
	rc := c.Evidence.Remote
	if !rc.Enabled {
		if len(rc.Sinks) > 0 && warnings != nil {
			*warnings = append(*warnings, Warning{
				Field:   "evidence.remote.sinks",
				Message: "sinks are configured but evidence.remote.enabled is false; no evidence will be forwarded",
			})
		}
		return nil
	}
	if !c.EffectiveEvidence().Enabled {
		return fmt.Errorf("evidence.remote.enabled requires evidence.enabled")
	}

	switch rc.DeliveryPolicy {
	case RemotePolicyBestEffort, RemotePolicyFailClosed:
	case "":
		return fmt.Errorf("evidence.remote.delivery_policy is required")
	default:
		return fmt.Errorf("evidence.remote.delivery_policy %q must be best_effort or fail_closed", rc.DeliveryPolicy)
	}

	if strings.TrimSpace(rc.QueueDir) == "" {
		return fmt.Errorf("evidence.remote.queue_dir is required when remote evidence delivery is enabled")
	}
	if rc.MaxQueueDepth < 1 || rc.MaxQueueDepth > 1_000_000 {
		return fmt.Errorf("evidence.remote.max_queue_depth (%d) must be in 1..1000000", rc.MaxQueueDepth)
	}
	if rc.MaxAttempts < 1 || rc.MaxAttempts > 100 {
		return fmt.Errorf("evidence.remote.max_attempts (%d) must be in 1..100", rc.MaxAttempts)
	}
	if rc.InitialBackoffMS < 10 || rc.InitialBackoffMS > 600_000 {
		return fmt.Errorf("evidence.remote.initial_backoff_ms (%d) must be in 10..600000", rc.InitialBackoffMS)
	}
	if rc.MaxBackoffMS < rc.InitialBackoffMS || rc.MaxBackoffMS > 3_600_000 {
		return fmt.Errorf("evidence.remote.max_backoff_ms (%d) must be >= initial_backoff_ms and <= 3600000", rc.MaxBackoffMS)
	}
	if rc.RequestTimeoutSeconds < 1 || rc.RequestTimeoutSeconds > 300 {
		return fmt.Errorf("evidence.remote.request_timeout_seconds (%d) must be in 1..300", rc.RequestTimeoutSeconds)
	}
	if rc.MaxRequestBytes < 4096 || rc.MaxRequestBytes > 16*1024*1024 {
		return fmt.Errorf("evidence.remote.max_request_bytes (%d) must be in 4096..16777216", rc.MaxRequestBytes)
	}
	if rc.DrainTimeoutSeconds < 1 || rc.DrainTimeoutSeconds > 300 {
		return fmt.Errorf("evidence.remote.drain_timeout_seconds (%d) must be in 1..300", rc.DrainTimeoutSeconds)
	}
	if rc.CheckpointInterval < 1 || rc.CheckpointInterval > 1_000_000 {
		return fmt.Errorf("evidence.remote.checkpoint_interval (%d) must be in 1..1000000", rc.CheckpointInterval)
	}
	if len(rc.Sinks) == 0 {
		return fmt.Errorf("evidence.remote.sinks must contain at least one sink when remote delivery is enabled")
	}

	seen := make(map[string]struct{}, len(rc.Sinks))
	for i, s := range rc.Sinks {
		if err := validateRemoteSink(i, s, rc.AllowInsecureHTTP, rc.AllowPrivateNetworks); err != nil {
			return err
		}
		name := strings.TrimSpace(s.Name)
		if _, dup := seen[name]; dup {
			return fmt.Errorf("evidence.remote.sinks[%d]: duplicate sink name %q", i, name)
		}
		seen[name] = struct{}{}
	}

	if rc.AllowInsecureHTTP && warnings != nil {
		*warnings = append(*warnings, Warning{
			Field:   "evidence.remote.allow_insecure_http",
			Message: "plain HTTP evidence delivery is enabled; remote records are not protected against network interception",
		})
	}
	if rc.AllowPrivateNetworks && warnings != nil {
		*warnings = append(*warnings, Warning{
			Field:   "evidence.remote.allow_private_networks",
			Message: "evidence delivery may reach loopback or private addresses; confirm this matches your deployment topology",
		})
	}
	return nil
}

func validateRemoteSink(index int, s RemoteSinkConfig, allowInsecureHTTP, allowPrivateNetworks bool) error {
	name := strings.TrimSpace(s.Name)
	if name == "" {
		return fmt.Errorf("evidence.remote.sinks[%d].name is required", index)
	}
	if len(name) > 64 {
		return fmt.Errorf("evidence.remote.sinks[%d].name must be 64 characters or fewer", index)
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !ok {
			return fmt.Errorf("evidence.remote.sinks[%d].name %q may contain only letters, digits, '.', '-', and '_'", index, name)
		}
	}
	switch s.Type {
	case RemoteSinkHTTPS, RemoteSinkWebhook, RemoteSinkObjectStore:
	default:
		return fmt.Errorf("evidence.remote.sinks[%d].type %q must be https, webhook, or object_store", index, s.Type)
	}

	raw := strings.TrimSpace(s.URL)
	if raw == "" {
		return fmt.Errorf("evidence.remote.sinks[%d].url is required", index)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("evidence.remote.sinks[%d].url is invalid: %v", index, err)
	}
	if parsed.User != nil {
		return fmt.Errorf("evidence.remote.sinks[%d].url must not embed credentials", index)
	}
	if parsed.Fragment != "" {
		return fmt.Errorf("evidence.remote.sinks[%d].url must not contain a fragment", index)
	}
	if parsed.Hostname() == "" {
		return fmt.Errorf("evidence.remote.sinks[%d].url must include a host", index)
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !allowInsecureHTTP {
			return fmt.Errorf("evidence.remote.sinks[%d].url uses plain HTTP; set evidence.remote.allow_insecure_http only for isolated test environments", index)
		}
	default:
		return fmt.Errorf("evidence.remote.sinks[%d].url scheme %q is not supported", index, parsed.Scheme)
	}
	_ = allowPrivateNetworks

	if strings.TrimSpace(s.TokenFile) == "" && strings.TrimSpace(s.AWSCredentialsFile) == "" {
		return fmt.Errorf("evidence.remote.sinks[%d] requires token_file or aws_credentials_file; unauthenticated delivery is not supported", index)
	}
	if strings.TrimSpace(s.TokenFile) != "" && strings.TrimSpace(s.AWSCredentialsFile) != "" {
		return fmt.Errorf("evidence.remote.sinks[%d] must use one authentication mode", index)
	}
	if s.Type == RemoteSinkObjectStore && strings.TrimSpace(s.AWSCredentialsFile) == "" && s.RequireAck != nil && *s.RequireAck {
		return fmt.Errorf("evidence.remote.sinks[%d]: object_store sinks cannot require a JSON acknowledgement", index)
	}
	if s.Type == RemoteSinkWebhook && strings.TrimSpace(s.AWSCredentialsFile) != "" {
		return fmt.Errorf("evidence.remote.sinks[%d]: webhook sinks cannot use AWS SigV4", index)
	}
	return nil
}
