// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/network"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

const envWatchmanAPIURL = "WATCHMAN_API_URL"

type adminClientOpts struct {
	ConfigFile string
	APIURL     string
	TokenFile  string
	JSONOut    bool
}

type adminClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func resolveAdminClient(opts adminClientOpts) (*adminClient, *config.Config, error) {
	var cfg *config.Config
	var err error
	if opts.ConfigFile != "" {
		cfg, err = config.LoadForRuntime(opts.ConfigFile)
		if err != nil {
			return nil, nil, cliutil.ExitCodeError(cliutil.ExitConfig, err)
		}
	} else {
		cfg = config.Defaults()
		_ = cfg.ResolveRuntimeCredentials()
	}

	apiURL := strings.TrimSpace(opts.APIURL)
	if apiURL == "" {
		apiURL = strings.TrimSpace(os.Getenv(envWatchmanAPIURL))
	}
	if apiURL == "" && cfg.KillSwitch.Listen != "" {
		host, port, serr := net.SplitHostPort(cfg.KillSwitch.Listen)
		if serr == nil {
			if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
				host = "127.0.0.1"
			}
			apiURL = "http://" + net.JoinHostPort(host, port)
		}
	}
	if apiURL == "" {
		return nil, cfg, errors.New("admin API URL required: pass --api-url, set WATCHMAN_API_URL, or configure kill_switch.listen")
	}
	u, err := url.Parse(apiURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, cfg, fmt.Errorf("invalid admin --api-url %q", redact.URL(apiURL))
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""

	var token string
	if opts.TokenFile != "" {
		token, err = readSecureTokenFile(opts.TokenFile)
		if err != nil {
			return nil, cfg, err
		}
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv(config.EnvKillSwitchAPIToken))
	}
	if token == "" {
		token = cfg.KillSwitchAPIToken()
	}
	if token == "" {
		return nil, cfg, errors.New("admin API bearer token required: pass --token-file, set " + config.EnvKillSwitchAPIToken + ", or configure kill_switch.api_token_file")
	}

	// Admin clients are operator-configured and usually target loopback or a
	// private control-plane address, so private networks are allowed. The
	// pinned dialer still rejects metadata, link-local, multicast, unspecified,
	// and zone-scoped addresses before connect, and never uses an environment
	// proxy. Redirects are explicitly refused so the bearer token cannot be
	// forwarded to another origin.
	dialer := network.NewPinnedDialer(network.NewResolver(network.ResolverConfig{
		Policy: &network.AddressPolicy{AllowPrivate: true},
	}))
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = dialer.DialContext
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("admin API redirects are disabled")
		},
	}

	return &adminClient{
		baseURL: u.String(),
		token:   token,
		http:    client,
	}, cfg, nil
}

func (c *adminClient) doJSON(ctx context.Context, method, path string, reqBody any) ([]byte, int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, 0, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("connect admin API %s: %w", redact.URL(c.baseURL), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return data, resp.StatusCode, fmt.Errorf("admin API redirects are disabled (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return data, resp.StatusCode, fmt.Errorf("admin API HTTP %d: %s", resp.StatusCode, redact.SanitizeLogString(strings.TrimSpace(string(data))))
	}
	return data, resp.StatusCode, nil
}
