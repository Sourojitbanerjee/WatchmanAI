// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
	"gopkg.in/yaml.v3"
)

type loadOptions struct {
	resolveRuntimeCredentials bool
	skipValidate              bool
	skipRuntimePathResolution bool
}

// Load reads, parses, defaults, and validates a Watchman configuration file.
// Use "-" to read configuration from stdin.
func Load(path string) (*Config, error) {
	return load(path, loadOptions{})
}

// LoadForRuntime loads a Watchman configuration file and resolves runtime
// credential files (such as kill_switch.api_token_file) and environment
// overrides.
func LoadForRuntime(path string) (*Config, error) {
	return load(path, loadOptions{resolveRuntimeCredentials: true})
}

// LoadBytes parses, defaults, and validates a Watchman configuration from raw
// YAML bytes.
func LoadBytes(data []byte) (*Config, error) {
	copied := append([]byte(nil), data...)
	return loadBytes(copied, "<memory>", ".", loadOptions{})
}

// LoadForInspection parses and defaults a Watchman configuration without
// resolving runtime credentials or running full validation. Malformed YAML,
// multi-document inputs, and non-finite floats still fail closed.
func LoadForInspection(path string) (*Config, error) {
	return load(path, loadOptions{skipValidate: true})
}

// LoadReload reads the config source once and returns the loaded Config along
// with the SHA-256 hex digest of the source bytes (even when parsing or
// validation fails, enabling callers to track unchanged broken reloads).
func LoadReload(path string) (*Config, string, error) {
	return loadWithSourceHash(path, loadOptions{resolveRuntimeCredentials: true})
}

func load(path string, opts loadOptions) (*Config, error) {
	cfg, _, err := loadWithSourceHash(path, opts)
	return cfg, err
}

func loadWithSourceHash(path string, opts loadOptions) (*Config, string, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, MaxConfigFileBytes+1))
		if err != nil {
			return nil, "", fmt.Errorf("reading config from stdin: %w", err)
		}
		if len(data) > MaxConfigFileBytes {
			return nil, "", fmt.Errorf("stdin config exceeds %d bytes", MaxConfigFileBytes)
		}
	} else {
		data, err = readStableRegularFile(filepath.Clean(path))
		if err != nil {
			return nil, "", fmt.Errorf("reading config %s: %w", path, err)
		}
	}

	sourceHash := sha256Hex(data)
	configDir := "."
	if path != "-" {
		configDir = filepath.Dir(filepath.Clean(path))
	}
	cfg, err := loadBytes(data, path, configDir, opts)
	return cfg, sourceHash, err
}

func loadBytes(data []byte, sourceName, configDir string, opts loadOptions) (*Config, error) {
	cfg := &Config{}

	// Reject YAML anchors, aliases, merge keys, and duplicate/ambiguous mapping
	// keys before typed decoding can resolve them into policy fields.
	var rawDoc yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&rawDoc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config %s: %w", sourceName, err)
	} else if err == nil {
		if err := rejectYAMLAmbiguities(&rawDoc); err != nil {
			return nil, fmt.Errorf("parsing config %s: %w", sourceName, err)
		}
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config %s: %w", sourceName, err)
	}

	// Enforce single-document YAML so an injected leading or trailing `---`
	// document cannot shadow policy settings.
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return nil, fmt.Errorf("parsing config %s: multiple YAML documents are not supported", sourceName)
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config %s: %w", sourceName, err)
	}

	if err := cfg.validateFiniteNumbers(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if err := cfg.validateRawPolicyIntegrity(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	cfg.rawBytes = append([]byte(nil), data...)
	cfg.runtimeConfigDir = configDir

	applySecurityDefaults(data, cfg)
	cfg.ApplyDefaults()

	if err := cfg.validateKillSwitchTokenSource(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	if !opts.skipRuntimePathResolution {
		if err := cfg.resolvePaths(configDir); err != nil {
			return nil, fmt.Errorf("invalid config: %w", err)
		}
	}

	if opts.resolveRuntimeCredentials {
		if err := cfg.ResolveRuntimeCredentials(); err != nil {
			return nil, err
		}
	}

	if !opts.skipValidate {
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("invalid config: %w", err)
		}
	}

	cfg.canonicalHashCache = &atomic.Value{}
	_ = cfg.CanonicalPolicyHash()
	return cfg, nil
}

func readStableRegularFile(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	if strings.ContainsRune(clean, 0) {
		return nil, fmt.Errorf("config path contains NUL byte")
	}
	before, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("config %q must not be a symlink", clean)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", clean)
	}
	if err := validateConfigFileTrust(clean, before); err != nil {
		return nil, err
	}
	if before.Size() > MaxConfigFileBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", clean, MaxConfigFileBytes)
	}

	f, err := securefile.OpenRegularNonblocking(clean)
	if err != nil {
		if !errors.Is(err, securefile.ErrUnsupportedSecureOpen) {
			return nil, err
		}
		f, err = os.Open(clean)
		if err != nil {
			return nil, err
		}
	}
	defer func() { _ = f.Close() }()

	openedInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(before, openedInfo) {
		return nil, fmt.Errorf("%q changed during open", clean)
	}
	if err := validateConfigFileTrust(clean, openedInfo); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxConfigFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxConfigFileBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", clean, MaxConfigFileBytes)
	}

	after, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if after.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%q changed into a symlink while reading", clean)
	}
	if !after.Mode().IsRegular() ||
		!os.SameFile(before, after) ||
		before.Size() != after.Size() ||
		!before.ModTime().Equal(after.ModTime()) ||
		before.Mode().Perm() != after.Mode().Perm() {
		return nil, fmt.Errorf("%q changed while reading", clean)
	}
	if err := validateConfigFileTrust(clean, after); err != nil {
		return nil, err
	}
	return data, nil
}

func (c *Config) resolvePaths(configDir string) error {
	resolveRel := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Clean(filepath.Join(configDir, p))
	}

	if c.Logging.File != "" {
		c.Logging.File = resolveRel(c.Logging.File)
	}
	if c.DLP.SecretsFile != "" {
		c.DLP.SecretsFile = resolveRel(c.DLP.SecretsFile)
	}
	if c.Rules.RulesDir != "" {
		c.Rules.RulesDir = resolveRel(c.Rules.RulesDir)
	}
	if c.TLSInterception.CACertPath != "" {
		c.TLSInterception.CACertPath = resolveRel(c.TLSInterception.CACertPath)
	}
	if c.TLSInterception.CAKeyPath != "" {
		c.TLSInterception.CAKeyPath = resolveRel(c.TLSInterception.CAKeyPath)
	}
	if c.KillSwitch.SentinelFile != "" {
		c.KillSwitch.SentinelFile = resolveRel(c.KillSwitch.SentinelFile)
	}
	if c.KillSwitch.APITokenFile != "" {
		c.KillSwitch.APITokenFile = resolveRel(c.KillSwitch.APITokenFile)
	}
	if c.Approvals.StateFile != "" {
		c.Approvals.StateFile = resolveRel(c.Approvals.StateFile)
	}
	if c.Sandbox.Workspace != "" {
		c.Sandbox.Workspace = resolveRel(c.Sandbox.Workspace)
	}
	if c.FlightRecorder.Dir != "" {
		c.FlightRecorder.Dir = resolveRel(c.FlightRecorder.Dir)
	}
	if c.FlightRecorder.SigningKeyPath != "" {
		c.FlightRecorder.SigningKeyPath = resolveRel(c.FlightRecorder.SigningKeyPath)
	}
	if c.Evidence.StoragePath != "" {
		c.Evidence.StoragePath = resolveRel(c.Evidence.StoragePath)
	}
	if c.Evidence.SigningKeyPath != "" {
		c.Evidence.SigningKeyPath = resolveRel(c.Evidence.SigningKeyPath)
	}
	if c.Evidence.PublicKeyPath != "" {
		if _, err := signing.ParsePublicKey(c.Evidence.PublicKeyPath); err != nil {
			c.Evidence.PublicKeyPath = resolveRel(c.Evidence.PublicKeyPath)
		}
	}
	if c.Evidence.ExportDirectory != "" {
		c.Evidence.ExportDirectory = resolveRel(c.Evidence.ExportDirectory)
	}
	for i, k := range c.Evidence.TrustedPublicKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			continue
		}
		if _, err := signing.ParsePublicKey(trimmed); err != nil {
			c.Evidence.TrustedPublicKeys[i] = resolveRel(trimmed)
		}
	}

	for i, raw := range c.FileSentry.WatchPaths {
		if raw == "" {
			return fmt.Errorf("file_sentry.watch_paths[%d] must not be empty", i)
		}
		if filepath.IsAbs(raw) {
			c.FileSentry.WatchPaths[i] = filepath.Clean(raw)
			continue
		}
		resolved := filepath.Clean(filepath.Join(configDir, raw))
		rel, err := filepath.Rel(configDir, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("file_sentry.watch_paths[%d] %q escapes config directory (use an absolute path instead)", i, raw)
		}
		c.FileSentry.WatchPaths[i] = resolved
	}
	return nil
}

// ResolveRuntimeCredentials resolves kill-switch API bearer token material and
// named RBAC principal tokens from environment or secure token files without
// storing secret values in YAML fields.
func (c *Config) ResolveRuntimeCredentials() error {
	if err := c.resolvePrincipalTokens(); err != nil {
		return err
	}
	if env := strings.TrimSpace(os.Getenv(EnvKillSwitchAPIToken)); env != "" {
		c.resolvedKillSwitchAPIToken = env
		c.killSwitchTokenResolved = true
		return nil
	}
	if c.KillSwitch.APIToken != "" {
		c.resolvedKillSwitchAPIToken = c.KillSwitch.APIToken
		c.killSwitchTokenResolved = true
		return nil
	}
	if c.KillSwitch.APITokenFile != "" {
		data, err := securefile.Read(c.KillSwitch.APITokenFile, securefile.Options{
			MaxBytes:        MaxKillSwitchTokenBytes,
			DisallowedPerms: 0o037,
		})
		if err != nil {
			return fmt.Errorf("reading kill_switch.api_token_file %q: %w", c.KillSwitch.APITokenFile, err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return fmt.Errorf("kill_switch.api_token_file %q is empty", c.KillSwitch.APITokenFile)
		}
		c.resolvedKillSwitchAPIToken = token
		c.killSwitchTokenResolved = true
		return nil
	}
	c.resolvedKillSwitchAPIToken = ""
	c.killSwitchTokenResolved = true
	return nil
}

func (c *Config) resolvePrincipalTokens() error {
	for i := range c.KillSwitch.Principals {
		p := &c.KillSwitch.Principals[i]
		if p.Token != "" && p.TokenFile != "" {
			return fmt.Errorf("kill_switch.principals[%d] (%q): token and token_file are mutually exclusive", i, p.Name)
		}
		if p.Token != "" {
			p.resolvedToken = p.Token
			p.tokenResolved = true
			continue
		}
		if p.TokenFile != "" {
			data, err := securefile.Read(p.TokenFile, securefile.Options{
				MaxBytes:        MaxKillSwitchTokenBytes,
				DisallowedPerms: 0o037,
			})
			if err != nil {
				return fmt.Errorf("reading kill_switch.principals[%d].token_file %q: %w", i, p.TokenFile, err)
			}
			token := strings.TrimSpace(string(data))
			if token == "" {
				return fmt.Errorf("kill_switch.principals[%d].token_file %q is empty", i, p.TokenFile)
			}
			p.resolvedToken = token
			p.tokenResolved = true
			continue
		}
		p.resolvedToken = ""
		p.tokenResolved = true
	}
	return nil
}

// KillSwitchAPIToken returns the resolved kill-switch API bearer token.
func (c *Config) KillSwitchAPIToken() string {
	if c.killSwitchTokenResolved {
		return c.resolvedKillSwitchAPIToken
	}
	if env := strings.TrimSpace(os.Getenv(EnvKillSwitchAPIToken)); env != "" {
		return env
	}
	return c.KillSwitch.APIToken
}

// KillSwitchTokenResolvedForDiagnostic reports whether runtime credential
// resolution ran on this Config instance.
func (c *Config) KillSwitchTokenResolvedForDiagnostic() bool {
	return c != nil && c.killSwitchTokenResolved
}

// validateFiniteNumbers rejects NaN and +/-Inf values before defaults or
// hashing touch them.
func (c *Config) validateFiniteNumbers() error {
	checks := []struct {
		name string
		val  float64
	}{
		{"fetch_proxy.monitoring.entropy_threshold", c.FetchProxy.Monitoring.EntropyThreshold},
		{"fetch_proxy.monitoring.subdomain_entropy_threshold", c.FetchProxy.Monitoring.SubdomainEntropyThreshold},
		{"request_body_scanning.content_entropy_threshold", c.RequestBodyScanning.ContentEntropyThreshold},
	}
	for _, chk := range checks {
		if math.IsNaN(chk.val) || math.IsInf(chk.val, 0) {
			return fmt.Errorf("%s must be a finite number", chk.name)
		}
	}
	return nil
}

// applySecurityDefaults sets plain bool fields whose secure default is true
// whenever they were omitted or explicitly null/blank in the YAML source.
func applySecurityDefaults(data []byte, cfg *Config) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return
	}
	root := documentMapping(&doc)

	setDefaultTrueIfAbsent := func(dst *bool, path ...string) {
		if !yamlHasNonNullField(root, path...) {
			*dst = true
		}
	}

	setDefaultTrueIfAbsent(&cfg.DLP.ScanEnv, "dlp", "scan_env")
	setDefaultTrueIfAbsent(&cfg.RequestBodyScanning.Enabled, "request_body_scanning", "enabled")
	setDefaultTrueIfAbsent(&cfg.RequestBodyScanning.ScanHeaders, "request_body_scanning", "scan_headers")
	setDefaultTrueIfAbsent(&cfg.RequestBodyScanning.ContentEntropyEnabled, "request_body_scanning", "content_entropy_enabled")
	setDefaultTrueIfAbsent(&cfg.ResponseScanning.Enabled, "response_scanning", "enabled")
	setDefaultTrueIfAbsent(&cfg.MCPInputScanning.Enabled, "mcp_input_scanning", "enabled")
	setDefaultTrueIfAbsent(&cfg.MCPToolScanning.Enabled, "mcp_tool_scanning", "enabled")
	setDefaultTrueIfAbsent(&cfg.Rules.TrustEmbeddedKeys, "rules", "trust_embedded_keys")
	setDefaultTrueIfAbsent(&cfg.Rules.AllowUnversionedBundleLoad, "rules", "allow_unversioned_bundle_load")
	setDefaultTrueIfAbsent(&cfg.AdaptiveEnforcement.CooperativeToolDownweight, "adaptive_enforcement", "cooperative_tool_downweight")
	cfg.evidenceEnabledExplicit = yamlHasNonNullField(root, "evidence", "enabled")
	cfg.flightRecorderEnabledSet = yamlHasNonNullField(root, "flight_recorder", "enabled")
	cfg.evidenceVerificationReqSet = yamlHasNonNullField(root, "evidence", "verification_required")
	cfg.flightRecorderReqReceiptsSet = yamlHasNonNullField(root, "flight_recorder", "require_receipts")
	if cfg.evidenceEnabledExplicit && cfg.Evidence.Enabled != nil && !cfg.flightRecorderEnabledSet {
		cfg.FlightRecorder.Enabled = *cfg.Evidence.Enabled
	} else {
		setDefaultTrueIfAbsent(&cfg.FlightRecorder.Enabled, "flight_recorder", "enabled")
	}
	setDefaultTrueIfAbsent(&cfg.Logging.IncludeAllowed, "logging", "include_allowed")
	setDefaultTrueIfAbsent(&cfg.Logging.IncludeBlocked, "logging", "include_blocked")
	setDefaultTrueIfAbsent(&cfg.HealthWatchdog.Enabled, "health_watchdog", "enabled")
}

func documentMapping(doc *yaml.Node) *yaml.Node {
	if doc == nil {
		return nil
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		return doc.Content[0]
	}
	if doc.Kind == yaml.MappingNode {
		return doc
	}
	return nil
}

func yamlHasNonNullField(node *yaml.Node, path ...string) bool {
	cur := node
	for _, key := range path {
		if cur == nil || cur.Kind != yaml.MappingNode {
			return false
		}
		var next *yaml.Node
		for i := 0; i+1 < len(cur.Content); i += 2 {
			if cur.Content[i].Value == key {
				next = cur.Content[i+1]
				break
			}
		}
		if next == nil {
			return false
		}
		cur = next
	}
	return cur != nil && cur.Tag != "!!null"
}
