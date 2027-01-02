// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Validate checks cfg for structural, syntactic, and security errors.
func (c *Config) Validate() error {
	_, err := c.ValidateWithWarnings()
	return err
}

// ValidateWithWarnings checks cfg for errors and returns non-fatal operator
// advisories alongside any error.
func (c *Config) ValidateWithWarnings() ([]Warning, error) {
	if c == nil {
		return nil, fmt.Errorf("config must not be nil")
	}

	var warnings []Warning

	if err := c.validateFiniteNumbers(); err != nil {
		return warnings, err
	}
	if c.Version != 1 {
		return warnings, fmt.Errorf("unsupported config version %d (expected 1)", c.Version)
	}
	if err := c.validateMode(); err != nil {
		return warnings, err
	}
	if c.Mode == ModeStrict && !c.EnforceEnabled() {
		return warnings, fmt.Errorf("mode strict requires enforce: true (downgrade to enforce: false is rejected)")
	}
	if err := c.validatePolicyIntegrity(); err != nil {
		return warnings, err
	}
	if c.Mode == ModeAudit && c.EnforceEnabled() {
		warnings = append(warnings, Warning{
			Field:   "mode",
			Message: "mode is audit while enforce is true; ordinary policy findings will still block unless enforce: false is set",
		})
	}
	if c.Sandbox.NetworkMode == "" || c.Sandbox.NetworkMode == SandboxNetworkInherit {
		warnings = append(warnings, Warning{
			Field:   "sandbox.network_mode",
			Message: "R-01: sandbox.network_mode is inherit; supervised child processes can open direct sockets bypassing Watchman proxies unless constrained by OS/container egress policy or sandbox.network_mode: deny",
		})
	}
	if c.ForwardProxy.Enabled && !c.TLSInterception.Enabled {
		warnings = append(warnings, Warning{
			Field:   "tls_interception.enabled",
			Message: "R-02: tls_interception.enabled is false; HTTPS CONNECT tunnels are opaque (destination/SNI policy only, no payload DLP/prompt-injection scanning)",
		})
	}
	if strings.TrimSpace(c.KillSwitch.Listen) != "" && len(c.KillSwitch.Principals) == 0 {
		warnings = append(warnings, Warning{
			Field:   "kill_switch.principals",
			Message: "legacy single-token admin mode is active; configure kill_switch.principals for named RBAC and verified actor/approver attribution",
		})
	}
	if strings.TrimSpace(c.Approvals.StateFile) != "" && strings.TrimSpace(c.Approvals.StateHMACKeyFile) == "" {
		warnings = append(warnings, Warning{
			Field:   "approvals.state_hmac_key_file",
			Message: "approvals.state_file is configured without state_hmac_key_file; same-UID tampering will not be detected via HMAC",
		})
	}
	if c.MCPToolScanning.PersistBaseline && strings.TrimSpace(c.MCPToolScanning.BaselineHMACKeyFile) == "" {
		warnings = append(warnings, Warning{
			Field:   "mcp_tool_scanning.baseline_hmac_key_file",
			Message: "mcp_tool_scanning.persist_baseline is enabled without baseline_hmac_key_file; same-UID baseline tampering will not be detected via HMAC",
		})
	}
	if err := c.validateHostsAndCIDRs(&warnings); err != nil {
		return warnings, err
	}
	if err := c.validateProxies(&warnings); err != nil {
		return warnings, err
	}
	if err := c.validateDetection(&warnings); err != nil {
		return warnings, err
	}
	if err := c.validateMCP(); err != nil {
		return warnings, err
	}
	if err := c.validateEnforcement(); err != nil {
		return warnings, err
	}
	if err := c.validateOperations(&warnings); err != nil {
		return warnings, err
	}

	return warnings, nil
}

func (c *Config) validateMode() error {
	switch c.Mode {
	case ModeStrict, ModeBalanced, ModeAudit, ModePermissive:
		return nil
	default:
		return fmt.Errorf("invalid mode %q (allowed: strict, balanced, audit, permissive)", c.Mode)
	}
}

func (c *Config) validateHostsAndCIDRs(warnings *[]Warning) error {
	for i, cidr := range c.Internal {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("internal[%d] %q: invalid CIDR: %w", i, cidr, err)
		}
	}
	for i, cidr := range c.KillSwitch.AllowlistCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("kill_switch.allowlist_cidrs[%d] %q: invalid CIDR: %w", i, cidr, err)
		}
	}

	highRiskExfil := map[string]bool{
		"api.telegram.org": true,
		"discord.com":      true,
		"discordapp.com":   true,
		"hooks.slack.com":  true,
		"pastebin.com":     true,
		"transfer.sh":      true,
	}

	for i, pat := range c.APIAllowlist {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("api_allowlist[%d]: %w", i, err)
		}
		norm := strings.ToLower(strings.TrimPrefix(pat, "*."))
		if highRiskExfil[norm] {
			*warnings = append(*warnings, Warning{
				Field:   "api_allowlist",
				Message: fmt.Sprintf("%q is a common data-exfiltration destination; ensure this exception is intentional", pat),
			})
		}
	}

	for i, pat := range c.TrustedDomains {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("trusted_domains[%d]: %w", i, err)
		}
		if strings.HasPrefix(pat, "*.") {
			*warnings = append(*warnings, Warning{
				Field:   "trusted_domains",
				Message: fmt.Sprintf("wildcard trusted domain %q exempts all subdomains from private-IP SSRF checks", pat),
			})
		}
	}

	for i, pat := range c.FetchProxy.Monitoring.Blocklist {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("fetch_proxy.monitoring.blocklist[%d]: %w", i, err)
		}
	}
	for i, pat := range c.FetchProxy.Monitoring.SubdomainEntropyExclusions {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("fetch_proxy.monitoring.subdomain_entropy_exclusions[%d]: %w", i, err)
		}
	}
	for i, pat := range c.FetchProxy.Monitoring.QueryEntropyExclusions {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("fetch_proxy.monitoring.query_entropy_exclusions[%d]: %w", i, err)
		}
	}

	return nil
}

func validateHostPattern(pat string) error {
	if pat == "" || strings.TrimSpace(pat) != pat || strings.ContainsAny(pat, " \t\r\n/\\") {
		return fmt.Errorf("invalid host pattern %q", pat)
	}
	if strings.Contains(pat, "://") {
		return fmt.Errorf("host pattern %q must not contain URL scheme", pat)
	}
	if pat == "*" || pat == "*.*" {
		return fmt.Errorf("overly broad wildcard host pattern %q is not allowed", pat)
	}
	if strings.Count(pat, "*") > 1 || (strings.Contains(pat, "*") && !strings.HasPrefix(pat, "*.")) {
		return fmt.Errorf("wildcard host pattern %q may only start with '*.'", pat)
	}
	return nil
}

func (c *Config) validateProxies(warnings *[]Warning) error {
	if err := validateListenAddr(c.FetchProxy.Listen, "fetch_proxy.listen", true); err != nil {
		return err
	}
	warnNonLoopbackListener(warnings, "fetch_proxy.listen", c.FetchProxy.Listen)
	if c.FetchProxy.TimeoutSeconds <= 0 {
		return fmt.Errorf("fetch_proxy.timeout_seconds must be positive")
	}
	if c.FetchProxy.MaxResponseMB <= 0 {
		return fmt.Errorf("fetch_proxy.max_response_mb must be positive")
	}
	m := c.FetchProxy.Monitoring
	if m.MaxURLLength <= 0 {
		return fmt.Errorf("fetch_proxy.monitoring.max_url_length must be positive")
	}
	if m.EntropyThreshold <= 0 || m.EntropyThreshold > 8 {
		return fmt.Errorf("fetch_proxy.monitoring.entropy_threshold must be in (0, 8]")
	}
	if m.SubdomainEntropyThreshold <= 0 || m.SubdomainEntropyThreshold > 8 {
		return fmt.Errorf("fetch_proxy.monitoring.subdomain_entropy_threshold must be in (0, 8]")
	}
	if m.MaxReqPerMinute < 0 {
		return fmt.Errorf("fetch_proxy.monitoring.max_requests_per_minute must not be negative")
	}
	if m.MaxDataPerMinute < 0 {
		return fmt.Errorf("fetch_proxy.monitoring.max_data_per_minute must not be negative")
	}
	for i, ex := range m.PathEntropyExclusions {
		if strings.TrimSpace(ex.Host) == "" || strings.TrimSpace(ex.PathPrefix) == "" {
			return fmt.Errorf("fetch_proxy.monitoring.path_entropy_exclusions[%d] requires host and path_prefix", i)
		}
	}

	if err := validateListenAddr(c.ForwardProxy.Listen, "forward_proxy.listen", false); err != nil {
		return err
	}
	warnNonLoopbackListener(warnings, "forward_proxy.listen", c.ForwardProxy.Listen)
	if c.ForwardProxy.MaxTunnelSeconds <= 0 || c.ForwardProxy.IdleTimeoutSeconds <= 0 {
		return fmt.Errorf("forward_proxy timeouts must be positive")
	}
	for i, port := range c.ForwardProxy.ConnectPorts {
		if port <= 0 || port > 65535 {
			return fmt.Errorf("forward_proxy.connect_ports[%d] (%d) must be in 1..65535", i, port)
		}
	}
	if strings.TrimSpace(c.ForwardProxy.EgressProxy) != "" {
		if err := validateEgressProxyURL(c.ForwardProxy.EgressProxy); err != nil {
			return fmt.Errorf("forward_proxy.egress_proxy: %w", err)
		}
	}

	if c.WebSocketProxy.MaxMessageBytes <= 0 || c.WebSocketProxy.MaxConcurrentConnections <= 0 ||
		c.WebSocketProxy.MaxConnectionSeconds <= 0 || c.WebSocketProxy.IdleTimeoutSeconds <= 0 {
		return fmt.Errorf("websocket_proxy limits and timeouts must be positive")
	}
	switch c.WebSocketProxy.OriginPolicy {
	case OriginPolicyRewrite, OriginPolicyForward:
	default:
		return fmt.Errorf("websocket_proxy.origin_policy %q must be %q or %q", c.WebSocketProxy.OriginPolicy, OriginPolicyRewrite, OriginPolicyForward)
	}

	if c.TLSInterception.Enabled {
		if c.TLSInterception.CACertPath == "" || c.TLSInterception.CAKeyPath == "" {
			return fmt.Errorf("tls_interception.ca_cert_path and ca_key_path are required when tls_interception.enabled is true")
		}
	}
	if ttl, err := time.ParseDuration(c.TLSInterception.CertTTL); err != nil || ttl <= 0 {
		return fmt.Errorf("tls_interception.cert_ttl %q must be a positive duration", c.TLSInterception.CertTTL)
	}
	if c.TLSInterception.CertCacheSize <= 0 || c.TLSInterception.MaxResponseBytes <= 0 {
		return fmt.Errorf("tls_interception.cert_cache_size and max_response_bytes must be positive")
	}

	if c.SSRF.DNSTimeoutSeconds <= 0 || c.DNS.TimeoutSeconds <= 0 || c.DNS.MaxIPsPerHost <= 0 {
		return fmt.Errorf("ssrf/dns timeouts and max_ips_per_host must be positive")
	}
	if err := c.validateSSRFAllowlist(); err != nil {
		return err
	}
	if err := c.validateDNSOverrides(); err != nil {
		return err
	}
	return nil
}

var nonOverridableSSRFRanges = func() []*net.IPNet {
	cidrs := []string{
		"169.254.0.0/16",     // IPv4 link-local (includes AWS/GCP/DO 169.254.169.254 IMDS)
		"168.63.129.16/32",   // Azure WireServer metadata
		"100.100.100.200/32", // Alibaba Cloud ECS metadata
		"fd00:ec2::254/128",  // AWS IMDSv6
		"fe80::/10",          // IPv6 link-local
		"224.0.0.0/4",        // IPv4 multicast
		"ff00::/8",           // IPv6 multicast
		"0.0.0.0/32",         // IPv4 unspecified
		"::/128",             // IPv6 unspecified
	}
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(fmt.Sprintf("config: invalid built-in non-overridable SSRF CIDR %q: %v", c, err))
		}
		nets = append(nets, n)
	}
	return nets
}()

func overlappingNonOverridableSSRFRange(allow *net.IPNet) string {
	if v4 := allow.IP.To4(); v4 != nil && len(allow.IP) == net.IPv6len {
		if ones, bits := allow.Mask.Size(); bits == 128 && ones >= 96 {
			allow = &net.IPNet{IP: v4, Mask: net.CIDRMask(ones-96, 32)}
		}
	}
	for _, n := range nonOverridableSSRFRanges {
		if allow.Contains(n.IP) || n.Contains(allow.IP) {
			return n.String()
		}
	}
	return ""
}

func validateEgressProxyURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if strings.ContainsAny(trimmed, "\r\n\t ") {
		return fmt.Errorf("must not contain whitespace or control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("scheme %q must be http or https", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("embedded credentials in egress_proxy URL are not allowed")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("host is required")
	}
	if p := u.Port(); p != "" {
		n, perr := strconv.Atoi(p)
		if perr != nil || n <= 0 || n > 65535 {
			return fmt.Errorf("invalid port %q", p)
		}
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("must not include path, query, or fragment")
	}
	return nil
}

func (c *Config) validateSSRFAllowlist() error {
	for i, cidr := range c.SSRF.IPAllowlist {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("ssrf.ip_allowlist[%d] %q: invalid CIDR: %w", i, cidr, err)
		}
		ones, _ := ipNet.Mask.Size()
		if ones == 0 {
			return fmt.Errorf("ssrf.ip_allowlist[%d] %q is a catch-all (/0) and would disable SSRF protection", i, cidr)
		}
		if !ip.Equal(ipNet.IP) {
			return fmt.Errorf("ssrf.ip_allowlist[%d] %q has host bits set (did you mean %q?)", i, cidr, ipNet.String())
		}
		if bad := overlappingNonOverridableSSRFRange(ipNet); bad != "" {
			return fmt.Errorf("ssrf.ip_allowlist[%d] %q overlaps the non-overridable %s range and cannot be allowlisted", i, cidr, bad)
		}
	}
	return nil
}

func (c *Config) validateDNSOverrides() error {
	seenHosts := make(map[string]string, len(c.DNS.HostOverrides))
	for host, ips := range c.DNS.HostOverrides {
		normalizedHost := strings.TrimSuffix(strings.TrimSpace(strings.ToLower(host)), ".")
		if normalizedHost == "" {
			return fmt.Errorf("dns.host_overrides: hostname key must be non-empty")
		}
		if strings.Contains(normalizedHost, "://") || strings.ContainsAny(normalizedHost, "/*?[]:") {
			return fmt.Errorf("dns.host_overrides: %q must be a hostname, not a URL, wildcard, IP, or host:port", host)
		}
		if strings.HasPrefix(normalizedHost, ".") || strings.HasSuffix(normalizedHost, ".") || strings.Contains(normalizedHost, "..") {
			return fmt.Errorf("dns.host_overrides: %q has an empty DNS label", host)
		}
		if net.ParseIP(normalizedHost) != nil {
			return fmt.Errorf("dns.host_overrides: %q is an IP literal; only hostnames may have overrides", host)
		}
		if prev, ok := seenHosts[normalizedHost]; ok {
			return fmt.Errorf("dns.host_overrides: %q duplicates %q after hostname normalization", host, prev)
		}
		seenHosts[normalizedHost] = host
		if len(ips) == 0 {
			return fmt.Errorf("dns.host_overrides[%q]: must provide at least one IP", host)
		}
		for i, ip := range ips {
			if net.ParseIP(ip) == nil {
				return fmt.Errorf("dns.host_overrides[%q][%d]: invalid IP %q", host, i, ip)
			}
		}
	}
	return nil
}

func (c *Config) validateDetection(warnings *[]Warning) error {
	if c.DLP.MinEnvSecretLength < 0 {
		return fmt.Errorf("dlp.min_env_secret_length must not be negative")
	}
	for i, h := range c.DLP.GitHubEnterpriseHosts {
		if err := validateExactHost(h); err != nil {
			return fmt.Errorf("dlp.github_enterprise_hosts[%d]: %w", i, err)
		}
	}
	for i, h := range c.DLP.GitLabHosts {
		if err := validateExactHost(h); err != nil {
			return fmt.Errorf("dlp.gitlab_hosts[%d]: %w", i, err)
		}
	}
	if !isAllowedAction(c.DLP.CardBareAction, ActionBlock, ActionWarn, ActionAllow) {
		return fmt.Errorf("dlp.card_bare_action %q must be block, warn, or allow", c.DLP.CardBareAction)
	}
	for i, p := range c.DLP.Patterns {
		if strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("dlp.patterns[%d].name must not be empty", i)
		}
		if p.Regex == "" {
			return fmt.Errorf("dlp.patterns[%d].regex must not be empty", i)
		}
		if _, err := regexp.Compile(p.Regex); err != nil {
			return fmt.Errorf("dlp.patterns[%d] (%s): invalid regex: %w", i, p.Name, err)
		}
		if p.Severity != "" && !isAllowedSeverity(p.Severity) {
			return fmt.Errorf("dlp.patterns[%d] (%s): invalid severity %q", i, p.Name, p.Severity)
		}
		if p.Action != "" && !isAllowedAction(p.Action, ActionBlock, ActionWarn, ActionRedact, ActionAllow) {
			return fmt.Errorf("dlp.patterns[%d] (%s): invalid action %q", i, p.Name, p.Action)
		}
		if p.Validator != "" && !isAllowedValidator(p.Validator) {
			return fmt.Errorf("dlp.patterns[%d] (%s): invalid validator %q", i, p.Name, p.Validator)
		}
		if p.KeywordWindow != nil && *p.KeywordWindow <= 0 {
			return fmt.Errorf("dlp.patterns[%d] (%s): keyword_window must be positive", i, p.Name)
		}
		for j, pat := range p.ExemptDomains {
			if err := validateHostPattern(pat); err != nil {
				return fmt.Errorf("dlp.patterns[%d] (%s).exempt_domains[%d]: %w", i, p.Name, j, err)
			}
		}
	}
	if err := c.validateCanaryTokens(); err != nil {
		return err
	}

	if c.SeedPhraseDetection.MinWords < 12 {
		return fmt.Errorf("seed_phrase_detection.min_words must be at least 12")
	}

	if !isAllowedAction(c.RequestBodyScanning.Action, ActionBlock, ActionWarn, ActionRedact, ActionAllow) {
		return fmt.Errorf("request_body_scanning.action %q is invalid", c.RequestBodyScanning.Action)
	}
	if c.RequestBodyScanning.MaxBodyBytes <= 0 {
		return fmt.Errorf("request_body_scanning.max_body_bytes must be positive")
	}
	if c.RequestBodyScanning.HeaderMode != HeaderModeSensitive && c.RequestBodyScanning.HeaderMode != HeaderModeAll {
		return fmt.Errorf("request_body_scanning.header_mode %q must be sensitive or all", c.RequestBodyScanning.HeaderMode)
	}
	if !isAllowedAction(c.RequestBodyScanning.ContentEntropyAction, ActionBlock, ActionWarn, ActionAllow) {
		return fmt.Errorf("request_body_scanning.content_entropy_action %q is invalid", c.RequestBodyScanning.ContentEntropyAction)
	}
	if c.RequestBodyScanning.ContentEntropyThreshold <= 0 || c.RequestBodyScanning.ContentEntropyThreshold > 8 {
		return fmt.Errorf("request_body_scanning.content_entropy_threshold must be in (0, 8]")
	}
	if c.RequestBodyScanning.ContentEntropyMinLength <= 0 {
		return fmt.Errorf("request_body_scanning.content_entropy_min_length must be positive")
	}

	if !isAllowedAction(c.ResponseScanning.Action, ActionBlock, ActionWarn, ActionStrip, ActionAllow) {
		return fmt.Errorf("response_scanning.action %q is invalid", c.ResponseScanning.Action)
	}
	if c.ResponseScanning.MaxScanBytes <= 0 {
		return fmt.Errorf("response_scanning.max_scan_bytes must be positive")
	}
	for i, pat := range c.ResponseScanning.ExemptDomains {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("response_scanning.exempt_domains[%d]: %w", i, err)
		}
	}
	for i, p := range c.ResponseScanning.Patterns {
		if strings.TrimSpace(p.Name) == "" || p.Regex == "" {
			return fmt.Errorf("response_scanning.patterns[%d] requires name and regex", i)
		}
		if _, err := regexp.Compile(p.Regex); err != nil {
			return fmt.Errorf("response_scanning.patterns[%d] (%s): invalid regex: %w", i, p.Name, err)
		}
		if p.Action != "" && !isAllowedAction(p.Action, ActionBlock, ActionWarn, ActionStrip, ActionAllow) {
			return fmt.Errorf("response_scanning.patterns[%d] (%s): invalid action %q", i, p.Name, p.Action)
		}
	}

	for i, s := range c.Suppress {
		if strings.TrimSpace(s.Rule) == "" || strings.TrimSpace(s.Path) == "" {
			return fmt.Errorf("suppress[%d] requires both rule and path", i)
		}
	}

	switch c.Rules.MinConfidence {
	case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
	default:
		return fmt.Errorf("rules.min_confidence %q must be high, medium, or low", c.Rules.MinConfidence)
	}
	for i, k := range c.Rules.TrustedKeys {
		if strings.TrimSpace(k.Name) == "" {
			return fmt.Errorf("rules.trusted_keys[%d].name must not be empty", i)
		}
		if !isLowerHexLen(k.PublicKey, 64) {
			return fmt.Errorf("rules.trusted_keys[%d] (%s): public_key must be 64 lowercase hex characters", i, k.Name)
		}
	}

	if c.DLP.Enabled != nil && !*c.DLP.Enabled {
		*warnings = append(*warnings, Warning{
			Field:   "dlp.enabled",
			Message: "configurable DLP is disabled; immutable core DLP rules remain documented for Phase 2 detection",
		})
	}

	return nil
}

func (c *Config) validateMCP() error {
	if !isAllowedAction(c.MCPInputScanning.Action, ActionBlock, ActionWarn, ActionRedact, ActionAllow) {
		return fmt.Errorf("mcp_input_scanning.action %q is invalid", c.MCPInputScanning.Action)
	}
	if !isAllowedAction(c.MCPInputScanning.OnParseError, ActionBlock, ActionWarn) {
		return fmt.Errorf("mcp_input_scanning.on_parse_error %q must be block or warn", c.MCPInputScanning.OnParseError)
	}
	if c.MCPInputScanning.ResponseTimeoutSeconds < 0 {
		return fmt.Errorf("mcp_input_scanning.response_timeout_seconds must not be negative")
	}
	if c.StreamingInspection.Action != "" && !isAllowedAction(c.StreamingInspection.Action, ActionBlock, ActionWarn, ActionStrip, ActionAllow) {
		return fmt.Errorf("streaming_inspection.action %q is invalid", c.StreamingInspection.Action)
	}
	if c.StreamingInspection.MaxEventBytes <= 0 {
		return fmt.Errorf("streaming_inspection.max_event_bytes must be positive")
	}
	if c.StreamingInspection.MaxTotalBytes < c.StreamingInspection.MaxEventBytes {
		return fmt.Errorf("streaming_inspection.max_total_bytes must be >= max_event_bytes")
	}
	if c.StreamingInspection.WindowBytes < 32 || c.StreamingInspection.WindowBytes > 64*1024 {
		return fmt.Errorf("streaming_inspection.window_bytes must be in [32, 65536]")
	}
	if c.StreamingInspection.MaxEvents <= 0 {
		return fmt.Errorf("streaming_inspection.max_events must be positive")
	}
	if c.StreamingInspection.IdleTimeoutSeconds <= 0 {
		return fmt.Errorf("streaming_inspection.idle_timeout_seconds must be positive")
	}
	if !isAllowedAction(c.MCPToolScanning.Action, ActionBlock, ActionWarn, ActionStrip, ActionAllow) {
		return fmt.Errorf("mcp_tool_scanning.action %q is invalid", c.MCPToolScanning.Action)
	}
	if c.MCPToolScanning.NewToolAdmission != NewToolAdmit && c.MCPToolScanning.NewToolAdmission != NewToolWithhold {
		return fmt.Errorf("mcp_tool_scanning.new_tool_admission %q must be admit or withhold", c.MCPToolScanning.NewToolAdmission)
	}
	if !isAllowedAction(c.MCPToolPolicy.DefaultAction, ActionAllow, ActionBlock, ActionAsk, ActionWarn) {
		return fmt.Errorf("mcp_tool_policy.default_action %q is invalid", c.MCPToolPolicy.DefaultAction)
	}
	for i, r := range c.MCPToolPolicy.Rules {
		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("mcp_tool_policy.rules[%d].tool must not be empty", i)
		}
		if _, err := regexp.Compile(r.Tool); err != nil {
			return fmt.Errorf("mcp_tool_policy.rules[%d].tool: invalid regex: %w", i, err)
		}
		if r.ArgPattern != "" {
			if _, err := regexp.Compile(r.ArgPattern); err != nil {
				return fmt.Errorf("mcp_tool_policy.rules[%d].arg_pattern: invalid regex: %w", i, err)
			}
		}
		if r.ArgKey != "" {
			if _, err := regexp.Compile(r.ArgKey); err != nil {
				return fmt.Errorf("mcp_tool_policy.rules[%d].arg_key: invalid regex: %w", i, err)
			}
		}
		if r.ArgType != "" {
			switch r.ArgType {
			case "string", "number", "boolean", "array", "object":
			default:
				return fmt.Errorf("mcp_tool_policy.rules[%d].arg_type %q is invalid", i, r.ArgType)
			}
		}
		if !isAllowedAction(r.Action, ActionAllow, ActionBlock, ActionAsk, ActionWarn, ActionDefer) {
			return fmt.Errorf("mcp_tool_policy.rules[%d].action %q is invalid", i, r.Action)
		}
	}
	if c.MCPSessionBinding.MaxSessions <= 0 {
		return fmt.Errorf("mcp_session_binding.max_sessions must be positive")
	}
	if c.MCPSessionBinding.UnknownToolAction != "" && !isAllowedAction(c.MCPSessionBinding.UnknownToolAction, ActionWarn, ActionBlock) {
		return fmt.Errorf("mcp_session_binding.unknown_tool_action %q must be warn or block", c.MCPSessionBinding.UnknownToolAction)
	}
	if c.MCPSessionBinding.NoBaselineAction != "" && !isAllowedAction(c.MCPSessionBinding.NoBaselineAction, ActionWarn, ActionBlock) {
		return fmt.Errorf("mcp_session_binding.no_baseline_action %q must be warn or block", c.MCPSessionBinding.NoBaselineAction)
	}
	if err := c.validateRequestPolicy(); err != nil {
		return err
	}
	if !isAllowedAction(c.ToolChainDetection.Action, ActionBlock, ActionWarn, ActionAllow) {
		return fmt.Errorf("tool_chain_detection.action %q is invalid", c.ToolChainDetection.Action)
	}
	if c.ToolChainDetection.MaxGap < 0 {
		return fmt.Errorf("tool_chain_detection.max_gap must not be negative")
	}
	if c.ToolChainDetection.TaintTTLSeconds < 0 {
		return fmt.Errorf("tool_chain_detection.taint_ttl_seconds must not be negative")
	}
	for i, p := range c.ToolChainDetection.Patterns {
		if strings.TrimSpace(p.Name) == "" || len(p.Sequence) < 2 {
			return fmt.Errorf("tool_chain_detection.patterns[%d] requires name and at least 2 sequence steps", i)
		}
	}
	if !isAllowedAction(c.A2AScanning.Action, ActionBlock, ActionWarn, ActionAllow) {
		return fmt.Errorf("a2a_scanning.action %q is invalid", c.A2AScanning.Action)
	}
	if c.BrowserShield.Strictness != ShieldStrictnessStandard && c.BrowserShield.Strictness != ShieldStrictnessStrict {
		return fmt.Errorf("browser_shield.strictness %q must be standard or strict", c.BrowserShield.Strictness)
	}
	switch c.BrowserShield.OversizeAction {
	case ShieldOversizeScanHead, ShieldOversizeBlock, ShieldOversizeAllow:
	default:
		return fmt.Errorf("browser_shield.oversize_action %q is invalid", c.BrowserShield.OversizeAction)
	}
	if c.BrowserShield.MaxShieldBytes <= 0 {
		return fmt.Errorf("browser_shield.max_shield_bytes must be positive")
	}
	if c.MediaPolicy.MaxBytes <= 0 {
		return fmt.Errorf("media_policy.max_bytes must be positive")
	}
	return nil
}

func (c *Config) validateRequestPolicy() error {
	if c.RequestPolicy == nil {
		return nil
	}
	rp := c.RequestPolicy
	for _, field := range []struct {
		name string
		val  string
	}{
		{"request_policy.on_parse_error", rp.OnParseError},
		{"request_policy.on_opaque_operation", rp.OnOpaqueOperation},
		{"request_policy.on_undecodable_encoding", rp.OnUndecodableEncoding},
	} {
		if field.val != "" && !isAllowedAction(field.val, ActionBlock, ActionWarn, ActionAllow) {
			return fmt.Errorf("%s %q must be block, warn, or allow", field.name, field.val)
		}
	}
	for i, r := range rp.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("request_policy.rules[%d].name must not be empty", i)
		}
		if !isAllowedAction(r.Action, ActionBlock, ActionWarn, ActionAllow) {
			return fmt.Errorf("request_policy.rules[%d].action %q must be block, warn, or allow", i, r.Action)
		}
		if r.Route.PathPattern != "" {
			if _, err := regexp.Compile(r.Route.PathPattern); err != nil {
				return fmt.Errorf("request_policy.rules[%d].route.path_pattern: invalid regex: %w", i, err)
			}
		}
		if r.GraphQLFieldPattern != "" {
			if _, err := regexp.Compile(r.GraphQLFieldPattern); err != nil {
				return fmt.Errorf("request_policy.rules[%d].graphql_field_pattern: invalid regex: %w", i, err)
			}
		}
		if r.GraphQLOperation != "" {
			switch strings.ToLower(r.GraphQLOperation) {
			case "query", "mutation", "subscription":
			default:
				return fmt.Errorf("request_policy.rules[%d].graphql_operation %q must be query, mutation, or subscription", i, r.GraphQLOperation)
			}
		}
		for j, h := range r.Route.Hosts {
			if err := validateHostPattern(h); err != nil {
				return fmt.Errorf("request_policy.rules[%d].route.hosts[%d]: %w", i, j, err)
			}
		}
	}
	return nil
}

func (c *Config) validateEnforcement() error {
	if err := c.validateKillSwitchTokenSource(); err != nil {
		return err
	}
	if err := validateListenAddr(c.KillSwitch.Listen, "kill_switch.listen", false); err != nil {
		return err
	}
	if c.Containment.DefaultDurationSeconds <= 0 || c.Containment.MaxDurationSeconds <= 0 {
		return fmt.Errorf("containment durations must be positive")
	}
	if c.Containment.DefaultDurationSeconds > c.Containment.MaxDurationSeconds {
		return fmt.Errorf("containment.default_duration_seconds (%d) must not exceed max_duration_seconds (%d)", c.Containment.DefaultDurationSeconds, c.Containment.MaxDurationSeconds)
	}
	if c.Containment.MaxContained <= 0 {
		return fmt.Errorf("containment.max_contained must be positive")
	}
	if c.Approvals.TTLSeconds <= 0 || c.Approvals.TTLSeconds > 86400 {
		return fmt.Errorf("approvals.ttl_seconds must be in 1..86400")
	}
	if c.Approvals.MaxPending <= 0 || c.Approvals.MaxPending > 10000 {
		return fmt.Errorf("approvals.max_pending must be in 1..10000")
	}
	if c.Sandbox.MaxOpenFiles <= 0 || c.Sandbox.MaxFileSizeMB <= 0 || c.Sandbox.GracefulShutdownSeconds <= 0 || c.Sandbox.MaxMemoryMB < 0 {
		return fmt.Errorf("sandbox resource limits and shutdown seconds must be valid")
	}
	if c.AdaptiveEnforcement.LevelDurationSeconds <= 0 || c.AdaptiveEnforcement.DeescalationCheckSeconds <= 0 {
		return fmt.Errorf("adaptive_enforcement durations must be positive")
	}
	if !isAllowedAction(c.SessionProfiling.AnomalyAction, ActionBlock, ActionWarn, ActionAllow) {
		return fmt.Errorf("session_profiling.anomaly_action %q is invalid", c.SessionProfiling.AnomalyAction)
	}
	if c.SessionProfiling.DomainBurst <= 0 || c.SessionProfiling.WindowMinutes <= 0 ||
		c.SessionProfiling.MaxSessions <= 0 || c.SessionProfiling.SessionTTLMinutes <= 0 ||
		c.SessionProfiling.CleanupIntervalSeconds <= 0 {
		return fmt.Errorf("session_profiling thresholds and intervals must be positive")
	}
	for _, tier := range []string{c.Airlock.Triggers.OnElevated, c.Airlock.Triggers.OnHigh, c.Airlock.Triggers.OnCritical} {
		switch tier {
		case AirlockTierNone, AirlockTierSoft, AirlockTierHard:
		default:
			return fmt.Errorf("invalid airlock trigger tier %q", tier)
		}
	}
	if c.Airlock.Timers.SoftMinutes <= 0 || c.Airlock.Timers.HardMinutes <= 0 || c.Airlock.Timers.DrainMinutes <= 0 {
		return fmt.Errorf("airlock timer minutes must be positive")
	}
	switch c.Sandbox.NetworkMode {
	case "", SandboxNetworkInherit, SandboxNetworkDeny:
	default:
		return fmt.Errorf("sandbox.network_mode %q must be %q or %q", c.Sandbox.NetworkMode, SandboxNetworkInherit, SandboxNetworkDeny)
	}
	if c.Sandbox.NetworkMode == SandboxNetworkDeny && !c.Sandbox.Enabled {
		return fmt.Errorf("sandbox.network_mode %q requires sandbox.enabled=true", SandboxNetworkDeny)
	}
	if c.Sandbox.BestEffort && c.Sandbox.Strict {
		return fmt.Errorf("sandbox.strict and sandbox.best_effort cannot both be true")
	}
	if err := validateBudgetConfig(c.Budget); err != nil {
		return err
	}
	if err := validateContractConfig(c.Contract); err != nil {
		return err
	}
	if err := validateMediationEnvelopeConfig(c.MediationEnvelope); err != nil {
		return err
	}
	if c.Sandbox.BestEffortExpiry != "" {
		exp, err := time.Parse(time.RFC3339, c.Sandbox.BestEffortExpiry)
		if err != nil {
			return fmt.Errorf("sandbox.best_effort_expiry %q must be RFC3339: %w", c.Sandbox.BestEffortExpiry, err)
		}
		if exp.After(time.Now().Add(MaxBestEffortHorizon)) {
			return fmt.Errorf("sandbox.best_effort_expiry exceeds maximum %s horizon", MaxBestEffortHorizon)
		}
	}
	if !isAllowedAction(c.FileSentry.Action, ActionWarn, ActionBlock) {
		return fmt.Errorf("file_sentry.action %q must be warn or block", c.FileSentry.Action)
	}
	if c.FileSentry.MaxFileBytes <= 0 {
		return fmt.Errorf("file_sentry.max_file_bytes must be positive")
	}
	return nil
}

func (c *Config) validateOperations(warnings *[]Warning) error {
	if err := c.validateEvidence(warnings); err != nil {
		return err
	}
	if c.FlightRecorder.CheckpointInterval <= 0 || c.FlightRecorder.MaxEntriesPerFile <= 0 {
		return fmt.Errorf("flight_recorder.checkpoint_interval and max_entries_per_file must be positive")
	}
	if c.Logging.Format != "json" && c.Logging.Format != "text" {
		return fmt.Errorf("logging.format %q must be json or text", c.Logging.Format)
	}
	switch c.Logging.Output {
	case "stdout", "stderr", "file", "both":
	default:
		return fmt.Errorf("logging.output %q must be stdout, stderr, file, or both", c.Logging.Output)
	}
	if (c.Logging.Output == "file" || c.Logging.Output == "both") && strings.TrimSpace(c.Logging.File) == "" {
		return fmt.Errorf("logging.file is required when logging.output is %q", c.Logging.Output)
	}
	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level %q must be debug, info, warn, or error", c.Logging.Level)
	}
	if err := validateListenAddr(c.MetricsListen, "metrics_listen", false); err != nil {
		return err
	}
	if err := c.validateTelemetry(); err != nil {
		return err
	}
	if c.HealthWatchdog.IntervalSeconds <= 0 {
		return fmt.Errorf("health_watchdog.interval_seconds must be positive")
	}
	if err := c.validateRuntimeLimits(); err != nil {
		return err
	}
	return nil
}

func (c *Config) validateRuntimeLimits() error {
	rl := c.RuntimeLimits
	checks := []struct {
		name string
		val  int
	}{
		{"runtime_limits.max_concurrent_connections", rl.MaxConcurrentConnections},
		{"runtime_limits.max_concurrent_http_requests", rl.MaxConcurrentHTTPRequests},
		{"runtime_limits.max_per_session_connections", rl.MaxPerSessionConnections},
		{"runtime_limits.max_header_bytes", rl.MaxHeaderBytes},
		{"runtime_limits.read_header_timeout_seconds", rl.ReadHeaderTimeoutSeconds},
		{"runtime_limits.read_timeout_seconds", rl.ReadTimeoutSeconds},
		{"runtime_limits.write_timeout_seconds", rl.WriteTimeoutSeconds},
		{"runtime_limits.idle_timeout_seconds", rl.IdleTimeoutSeconds},
		{"runtime_limits.shutdown_timeout_seconds", rl.ShutdownTimeoutSeconds},
		{"runtime_limits.max_queued_work", rl.MaxQueuedWork},
		{"runtime_limits.max_pending_evidence", rl.MaxPendingEvidence},
	}
	for _, chk := range checks {
		if chk.val <= 0 {
			return fmt.Errorf("%s must be positive", chk.name)
		}
	}
	return nil
}

func (c *Config) validateEvidence(warnings *[]Warning) error {
	if c.evidenceEnabledExplicit && c.flightRecorderEnabledSet &&
		c.Evidence.Enabled != nil && *c.Evidence.Enabled != c.FlightRecorder.Enabled {
		return fmt.Errorf("conflicting evidence.enabled (%v) and flight_recorder.enabled (%v)", *c.Evidence.Enabled, c.FlightRecorder.Enabled)
	}
	if c.evidenceVerificationReqSet && c.flightRecorderReqReceiptsSet &&
		c.Evidence.VerificationRequired != nil && *c.Evidence.VerificationRequired != c.FlightRecorder.RequireReceipts {
		return fmt.Errorf("conflicting evidence.verification_required (%v) and flight_recorder.require_receipts (%v)", *c.Evidence.VerificationRequired, c.FlightRecorder.RequireReceipts)
	}
	if c.Evidence.StoragePath != "" && c.FlightRecorder.Dir != "" && c.Evidence.StoragePath != c.FlightRecorder.Dir {
		return fmt.Errorf("conflicting evidence.storage_path (%q) and flight_recorder.dir (%q)", c.Evidence.StoragePath, c.FlightRecorder.Dir)
	}
	if c.Evidence.SigningKeyPath != "" && c.FlightRecorder.SigningKeyPath != "" && c.Evidence.SigningKeyPath != c.FlightRecorder.SigningKeyPath {
		return fmt.Errorf("conflicting evidence.signing_key_path (%q) and flight_recorder.signing_key_path (%q)", c.Evidence.SigningKeyPath, c.FlightRecorder.SigningKeyPath)
	}

	eff := c.EffectiveEvidence()
	switch eff.RecordingPolicy {
	case EvidenceRecordingAll, EvidenceRecordingSecurityEvents, EvidenceRecordingBlocksOnly, EvidenceRecordingNone:
	default:
		return fmt.Errorf("evidence.recording_policy %q must be all, security_events, blocks_only, or none", eff.RecordingPolicy)
	}
	if eff.RetentionDays < 1 || eff.RetentionDays > 36500 {
		return fmt.Errorf("evidence.retention_days (%d) must be in 1..36500", eff.RetentionDays)
	}
	if eff.MaxStorageBytes < 4096 {
		return fmt.Errorf("evidence.maximum_storage_bytes (%d) must be at least 4096", eff.MaxStorageBytes)
	}
	switch eff.FsyncPolicy {
	case EvidenceFsyncEveryEntry, EvidenceFsyncCheckpoint, EvidenceFsyncNone:
	default:
		return fmt.Errorf("evidence.fsync_policy %q must be every_entry, checkpoint, or none", eff.FsyncPolicy)
	}
	switch eff.FailPolicy {
	case EvidenceFailClosed, EvidenceFailWarn:
	default:
		return fmt.Errorf("evidence.fail_policy %q must be fail_closed or warn", eff.FailPolicy)
	}
	if eff.VerificationRequired {
		if !eff.Enabled {
			return fmt.Errorf("evidence.verification_required cannot be true while evidence is disabled")
		}
		if eff.SigningKeyPath == "" && eff.PublicKeyPath == "" && len(eff.TrustedPublicKeys) == 0 && warnings != nil {
			*warnings = append(*warnings, Warning{
				Field:   "evidence.verification_required",
				Message: "verification_required is true without signing_key_path, public_key_path, or trusted_public_keys; runtime receipt signing and verification require explicit keys",
			})
		}
	}
	for i, k := range eff.TrustedPublicKeys {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("evidence.trusted_public_keys[%d] must not be empty", i)
		}
	}
	return c.validateRemoteEvidence(warnings)
}

func (c *Config) validateKillSwitchTokenSource() error {
	if c.KillSwitch.APIToken != "" && c.KillSwitch.APITokenFile != "" {
		return fmt.Errorf("kill_switch.api_token and kill_switch.api_token_file are mutually exclusive")
	}
	seenNames := make(map[string]struct{}, len(c.KillSwitch.Principals))
	for i, p := range c.KillSwitch.Principals {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return fmt.Errorf("kill_switch.principals[%d].name is required", i)
		}
		if strings.ContainsAny(name, "\r\n\t\x00") {
			return fmt.Errorf("kill_switch.principals[%d].name contains control characters", i)
		}
		if _, dup := seenNames[name]; dup {
			return fmt.Errorf("kill_switch.principals[%d].name %q is duplicated", i, name)
		}
		seenNames[name] = struct{}{}
		switch p.Role {
		case RoleViewer, RoleOperator, RoleApprover, RoleAdmin:
		default:
			return fmt.Errorf("kill_switch.principals[%d].role %q must be viewer, operator, approver, or admin", i, p.Role)
		}
		if p.Token != "" && p.TokenFile != "" {
			return fmt.Errorf("kill_switch.principals[%d] (%q): token and token_file are mutually exclusive", i, name)
		}
		if p.Token == "" && p.TokenFile == "" {
			return fmt.Errorf("kill_switch.principals[%d] (%q): token or token_file is required", i, name)
		}
	}
	hasCert := strings.TrimSpace(c.KillSwitch.TLSCertFile) != ""
	hasKey := strings.TrimSpace(c.KillSwitch.TLSKeyFile) != ""
	if hasCert != hasKey {
		return fmt.Errorf("kill_switch.tls_cert_file and kill_switch.tls_key_file must both be set together")
	}
	if strings.TrimSpace(c.KillSwitch.TLSClientCAFile) != "" && !hasCert {
		return fmt.Errorf("kill_switch.tls_client_ca_file requires kill_switch.tls_cert_file and kill_switch.tls_key_file")
	}
	if listen := strings.TrimSpace(c.KillSwitch.Listen); listen != "" {
		host, port, err := net.SplitHostPort(listen)
		if err != nil || !isValidPort(port) {
			return fmt.Errorf("kill_switch.listen %q must be host:port", listen)
		}
		if !isLoopbackHost(host) && !hasCert && !c.KillSwitch.AllowPlaintextRemote {
			return fmt.Errorf("kill_switch.listen %q is not loopback and requires TLS (tls_cert_file/tls_key_file) or allow_plaintext_remote: true", listen)
		}
	}
	return nil
}

func warnNonLoopbackListener(warnings *[]Warning, field, addr string) {
	if warnings == nil || strings.TrimSpace(addr) == "" {
		return
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || isLoopbackHost(host) {
		return
	}
	*warnings = append(*warnings, Warning{
		Field:   field,
		Message: fmt.Sprintf("%s %q is not a loopback address; mediation listeners do not authenticate clients and must be protected by host firewall or network policy", field, addr),
	})
}

func validateListenAddr(addr, field string, required bool) error {
	if addr == "" {
		if required {
			return fmt.Errorf("%s must not be empty", field)
		}
		return nil
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return fmt.Errorf("%s %q must be host:port", field, addr)
	}
	return nil
}

func isAllowedAction(action string, allowed ...string) bool {
	for _, a := range allowed {
		if action == a {
			return true
		}
	}
	return false
}

func isAllowedSeverity(sev string) bool {
	switch sev {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

func isAllowedValidator(v string) bool {
	switch v {
	case ValidatorLuhn, ValidatorMod97, ValidatorABA, ValidatorWIF, ValidatorDEA, ValidatorNPI, ValidatorBech32, ValidatorBase58Check, ValidatorEIP55, ValidatorSolana:
		return true
	default:
		return false
	}
}

func isLowerHexLen(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func validateExactHost(host string) error {
	if err := validateHostPattern(host); err != nil {
		return err
	}
	if strings.Contains(host, "*") {
		return fmt.Errorf("host %q must be an exact hostname, not a wildcard", host)
	}
	return nil
}

var canaryEnvVarPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (c *Config) validateCanaryTokens() error {
	if c.CanaryTokens.Enabled && len(c.CanaryTokens.Tokens) == 0 {
		return fmt.Errorf("canary_tokens.enabled is true but canary_tokens.tokens is empty")
	}
	seenNames := make(map[string]struct{}, len(c.CanaryTokens.Tokens))
	seenValues := make(map[string]struct{}, len(c.CanaryTokens.Tokens))
	for i := range c.CanaryTokens.Tokens {
		tok := &c.CanaryTokens.Tokens[i]
		tok.Name = strings.TrimSpace(tok.Name)
		tok.Value = strings.TrimSpace(tok.Value)
		tok.EnvVar = strings.TrimSpace(tok.EnvVar)

		if tok.Name == "" {
			return fmt.Errorf("canary_tokens.tokens[%d].name is required", i)
		}
		if tok.Value == "" {
			return fmt.Errorf("canary_tokens.tokens[%d].value is required", i)
		}
		if len(tok.Value) < 8 {
			return fmt.Errorf("canary_tokens.tokens[%d].value must be at least 8 characters", i)
		}
		key := strings.ToLower(tok.Name)
		if _, exists := seenNames[key]; exists {
			return fmt.Errorf("canary_tokens.tokens[%d].name %q is duplicated", i, tok.Name)
		}
		seenNames[key] = struct{}{}
		if _, exists := seenValues[tok.Value]; exists {
			return fmt.Errorf("canary_tokens.tokens[%d].value is duplicated", i)
		}
		seenValues[tok.Value] = struct{}{}
		if tok.EnvVar != "" && !canaryEnvVarPattern.MatchString(tok.EnvVar) {
			return fmt.Errorf("canary_tokens.tokens[%d].env_var %q is invalid", i, tok.EnvVar)
		}
	}
	return nil
}
