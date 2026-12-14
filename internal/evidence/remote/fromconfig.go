// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// FromConfig builds a Forwarder from validated configuration. It returns
// (nil, nil) when remote delivery is disabled. An optional Metrics sink receives
// bounded delivery counters.
func FromConfig(cfg *config.Config, metrics ...Metrics) (*Forwarder, error) {
	if cfg == nil {
		return nil, nil
	}
	rc := cfg.Evidence.Remote
	if !rc.Enabled {
		return nil, nil
	}
	pool, err := LoadCAFile(rc.CAFile)
	if err != nil {
		return nil, err
	}
	built := make([]sink.Sink, 0, len(rc.Sinks))
	for _, sc := range rc.Sinks {
		token, terr := LoadBearerToken(sc.TokenFile)
		if terr != nil {
			return nil, fmt.Errorf("evidence sink %q: %w", sc.Name, terr)
		}
		var aws *AWSConfig
		if strings.TrimSpace(sc.AWSCredentialsFile) != "" {
			loaded, aerr := LoadAWSCredentials(sc.AWSCredentialsFile)
			if aerr != nil {
				return nil, fmt.Errorf("evidence sink %q: %w", sc.Name, aerr)
			}
			aws = &loaded
		}
		ep, eerr := NewEndpoint(EndpointConfig{
			URL:                  sc.URL,
			AllowInsecureHTTP:    rc.AllowInsecureHTTP,
			AllowPrivateNetworks: rc.AllowPrivateNetworks,
			Timeout:              time.Duration(rc.RequestTimeoutSeconds) * time.Second,
			RootCAs:              pool,
		})
		if eerr != nil {
			return nil, fmt.Errorf("evidence sink %q: %w", sc.Name, eerr)
		}
		requireAck := sc.Type == config.RemoteSinkHTTPS
		if sc.RequireAck != nil {
			requireAck = *sc.RequireAck
		}
		s, serr := NewHTTPSink(HTTPSinkConfig{
			Name:            sc.Name,
			Type:            sc.Type,
			Endpoint:        ep,
			BearerToken:     token,
			AWS:             aws,
			RequireAck:      requireAck,
			MaxRequestBytes: rc.MaxRequestBytes,
		})
		if serr != nil {
			return nil, serr
		}
		built = append(built, s)
	}

	publishCheckpoints := true
	if rc.PublishCheckpoints != nil {
		publishCheckpoints = *rc.PublishCheckpoints
	}
	var m Metrics
	if len(metrics) > 0 {
		m = metrics[0]
	}
	return NewForwarder(Config{
		Metrics:            m,
		Dir:                rc.QueueDir,
		Policy:             rc.DeliveryPolicy,
		MaxQueueDepth:      rc.MaxQueueDepth,
		MaxAttempts:        rc.MaxAttempts,
		InitialBackoff:     time.Duration(rc.InitialBackoffMS) * time.Millisecond,
		MaxBackoff:         time.Duration(rc.MaxBackoffMS) * time.Millisecond,
		RequestTimeout:     time.Duration(rc.RequestTimeoutSeconds) * time.Second,
		DrainTimeout:       time.Duration(rc.DrainTimeoutSeconds) * time.Second,
		PublishCheckpoints: publishCheckpoints,
		CheckpointInterval: rc.CheckpointInterval,
		Sinks:              built,
	})
}

// LoadBearerToken reads a 0600-style token file. The value is never logged.
func LoadBearerToken(path string) (string, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return "", nil
	}
	raw, err := securefile.Read(clean, securefile.Options{
		MaxBytes:        8192,
		DisallowedPerms: securefile.DisallowGroupOrWorldAccess,
		RejectSymlink:   true,
	})
	if err != nil {
		return "", fmt.Errorf("read token_file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("token_file is empty")
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return "", fmt.Errorf("token_file must contain a single token without whitespace")
	}
	return token, nil
}

// LoadCAFile loads an optional PEM CA bundle for private endpoints.
func LoadCAFile(path string) (*x509.CertPool, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return nil, nil
	}
	raw, err := securefile.Read(clean, securefile.Options{
		MaxBytes:        1024 * 1024,
		DisallowedPerms: securefile.DisallowGroupOrWorldWrite,
		RejectSymlink:   true,
	})
	if err != nil {
		return nil, fmt.Errorf("evidence.remote.ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("evidence.remote.ca_file %q contains no valid PEM certificates", clean)
	}
	return pool, nil
}

// MaskEndpointURL renders a destination for reports without its path or query,
// which may contain deployment-specific identifiers.
func MaskEndpointURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return "invalid"
	}
	return parsed.Scheme + "://" + parsed.Host
}
