// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sync/atomic"
)

// Hash returns the SHA-256 hex digest of the raw YAML config bytes, or
// HashDefaults when constructed via Defaults().
func (c *Config) Hash() string {
	if c == nil || c.rawBytes == nil {
		return HashDefaults
	}
	return sha256Hex(c.rawBytes)
}

// CanonicalPolicyHash returns a deterministic SHA-256 hex digest over the
// policy-semantic fields of Config. It is insensitive to YAML formatting,
// comments, key ordering, and operational plumbing (listen sockets, log sinks,
// file paths), while changing whenever enforcement policy changes.
func (c *Config) CanonicalPolicyHash() string {
	if c == nil {
		return ""
	}
	if c.canonicalHashCache == nil {
		return c.computeCanonicalPolicyHash()
	}
	if cached, ok := c.canonicalHashCache.Load().(string); ok && cached != "" {
		return cached
	}
	h := c.computeCanonicalPolicyHash()
	c.canonicalHashCache.Store(h)
	return h
}

func (c *Config) computeCanonicalPolicyHash() string {
	data, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return sha256Hex(data)
}

// Clone returns a deep copy of Config with an isolated canonical hash cache.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	clone := *c
	clone.canonicalHashCache = &atomic.Value{}
	clone.Enforce = cloneBoolPtr(c.Enforce)
	clone.ExplainBlocks = cloneBoolPtr(c.ExplainBlocks)
	clone.rawBytes = slices.Clone(c.rawBytes)
	clone.KillSwitch.Principals = slices.Clone(c.KillSwitch.Principals)
	clone.KillSwitch.AllowedHosts = slices.Clone(c.KillSwitch.AllowedHosts)
	clone.KillSwitch.AllowedOrigins = slices.Clone(c.KillSwitch.AllowedOrigins)
	clone.APIAllowlist = slices.Clone(c.APIAllowlist)
	clone.TrustedDomains = slices.Clone(c.TrustedDomains)
	clone.Internal = slices.Clone(c.Internal)
	clone.Suppress = slices.Clone(c.Suppress)

	clone.FetchProxy.Monitoring.Blocklist = slices.Clone(c.FetchProxy.Monitoring.Blocklist)
	clone.FetchProxy.Monitoring.SubdomainEntropyExclusions = slices.Clone(c.FetchProxy.Monitoring.SubdomainEntropyExclusions)
	clone.FetchProxy.Monitoring.QueryEntropyExclusions = slices.Clone(c.FetchProxy.Monitoring.QueryEntropyExclusions)
	clone.FetchProxy.Monitoring.PathEntropyExclusions = slices.Clone(c.FetchProxy.Monitoring.PathEntropyExclusions)
	clone.FetchProxy.Monitoring.ScanNestedURLs = cloneBoolPtr(c.FetchProxy.Monitoring.ScanNestedURLs)

	clone.ForwardProxy.SNIVerification = cloneBoolPtr(c.ForwardProxy.SNIVerification)
	clone.ForwardProxy.ConnectPorts = slices.Clone(c.ForwardProxy.ConnectPorts)

	clone.WebSocketProxy.ScanTextFrames = cloneBoolPtr(c.WebSocketProxy.ScanTextFrames)
	clone.WebSocketProxy.StripCompression = cloneBoolPtr(c.WebSocketProxy.StripCompression)
	clone.WebSocketProxy.ContentEntropyExclusions = slices.Clone(c.WebSocketProxy.ContentEntropyExclusions)

	clone.TLSInterception.PassthroughDomains = slices.Clone(c.TLSInterception.PassthroughDomains)
	clone.SSRF.BlockMetadata = cloneBoolPtr(c.SSRF.BlockMetadata)
	clone.SSRF.FailClosed = cloneBoolPtr(c.SSRF.FailClosed)
	clone.SSRF.IPAllowlist = slices.Clone(c.SSRF.IPAllowlist)
	clone.DNS.Servers = slices.Clone(c.DNS.Servers)
	if c.DNS.HostOverrides != nil {
		overrides := make(map[string][]string, len(c.DNS.HostOverrides))
		for k, v := range c.DNS.HostOverrides {
			overrides[k] = slices.Clone(v)
		}
		clone.DNS.HostOverrides = overrides
	}

	clone.DLP.Enabled = cloneBoolPtr(c.DLP.Enabled)
	clone.DLP.IncludeDefaults = cloneBoolPtr(c.DLP.IncludeDefaults)
	clone.DLP.GitHubEnterpriseHosts = slices.Clone(c.DLP.GitHubEnterpriseHosts)
	clone.DLP.GitLabHosts = slices.Clone(c.DLP.GitLabHosts)
	if c.DLP.Patterns != nil {
		patterns := make([]DLPPattern, len(c.DLP.Patterns))
		for i, p := range c.DLP.Patterns {
			patterns[i] = p
			patterns[i].Keywords = slices.Clone(p.Keywords)
			patterns[i].ExemptDomains = slices.Clone(p.ExemptDomains)
			if p.KeywordWindow != nil {
				w := *p.KeywordWindow
				patterns[i].KeywordWindow = &w
			}
		}
		clone.DLP.Patterns = patterns
	}
	clone.CanaryTokens.Tokens = slices.Clone(c.CanaryTokens.Tokens)
	clone.SeedPhraseDetection.Enabled = cloneBoolPtr(c.SeedPhraseDetection.Enabled)
	clone.SeedPhraseDetection.VerifyChecksum = cloneBoolPtr(c.SeedPhraseDetection.VerifyChecksum)

	clone.RequestBodyScanning.SensitiveHeaders = slices.Clone(c.RequestBodyScanning.SensitiveHeaders)
	clone.RequestBodyScanning.ContentEntropyExclusions = slices.Clone(c.RequestBodyScanning.ContentEntropyExclusions)
	clone.ResponseScanning.IncludeDefaults = cloneBoolPtr(c.ResponseScanning.IncludeDefaults)
	clone.ResponseScanning.ExemptDomains = slices.Clone(c.ResponseScanning.ExemptDomains)
	clone.ResponseScanning.Patterns = slices.Clone(c.ResponseScanning.Patterns)

	clone.Rules.Disabled = slices.Clone(c.Rules.Disabled)
	clone.Rules.TrustedKeys = slices.Clone(c.Rules.TrustedKeys)
	clone.MCPInputScanning.ProtectControlFiles = cloneBoolPtr(c.MCPInputScanning.ProtectControlFiles)
	if c.MCPToolPolicy.Rules != nil {
		rules := make([]ToolPolicyRule, len(c.MCPToolPolicy.Rules))
		for i, r := range c.MCPToolPolicy.Rules {
			rules[i] = r
			rules[i].ArgValueIn = slices.Clone(r.ArgValueIn)
		}
		clone.MCPToolPolicy.Rules = rules
	}
	if c.RequestPolicy != nil {
		rp := *c.RequestPolicy
		if rp.Rules != nil {
			rules := make([]RequestPolicyRule, len(rp.Rules))
			for i, r := range rp.Rules {
				rules[i] = r
				rules[i].Route.Hosts = slices.Clone(r.Route.Hosts)
				rules[i].Route.Methods = slices.Clone(r.Route.Methods)
				rules[i].DiscriminatorValues = slices.Clone(r.DiscriminatorValues)
			}
			rp.Rules = rules
		}
		clone.RequestPolicy = &rp
	}
	if c.ToolChainDetection.Patterns != nil {
		patterns := make([]ChainPattern, len(c.ToolChainDetection.Patterns))
		for i, p := range c.ToolChainDetection.Patterns {
			patterns[i] = p
			patterns[i].Sequence = slices.Clone(p.Sequence)
		}
		clone.ToolChainDetection.Patterns = patterns
	}
	clone.BrowserShield.ExemptDomains = slices.Clone(c.BrowserShield.ExemptDomains)
	clone.MediaPolicy.Enabled = cloneBoolPtr(c.MediaPolicy.Enabled)
	clone.MediaPolicy.StripAudioVideo = cloneBoolPtr(c.MediaPolicy.StripAudioVideo)
	clone.MediaPolicy.StripMetadata = cloneBoolPtr(c.MediaPolicy.StripMetadata)
	clone.MediaPolicy.AllowedTypes = slices.Clone(c.MediaPolicy.AllowedTypes)

	clone.KillSwitch.HealthExempt = cloneBoolPtr(c.KillSwitch.HealthExempt)
	clone.KillSwitch.MetricsExempt = cloneBoolPtr(c.KillSwitch.MetricsExempt)
	clone.KillSwitch.APIExempt = cloneBoolPtr(c.KillSwitch.APIExempt)
	clone.KillSwitch.CloseExisting = cloneBoolPtr(c.KillSwitch.CloseExisting)
	clone.KillSwitch.AllowlistCIDRs = slices.Clone(c.KillSwitch.AllowlistCIDRs)

	clone.Containment.BlockAllOnHard = cloneBoolPtr(c.Containment.BlockAllOnHard)
	clone.Containment.ProhibitedActions = slices.Clone(c.Containment.ProhibitedActions)
	clone.Approvals.RequirePolicyMatch = cloneBoolPtr(c.Approvals.RequirePolicyMatch)
	clone.Sandbox.DisableCoreDumps = cloneBoolPtr(c.Sandbox.DisableCoreDumps)
	clone.Sandbox.KillProcessTree = cloneBoolPtr(c.Sandbox.KillProcessTree)
	clone.Sandbox.CleanEnv = cloneBoolPtr(c.Sandbox.CleanEnv)
	clone.Sandbox.LandlockReadOnlyPaths = slices.Clone(c.Sandbox.LandlockReadOnlyPaths)
	clone.Sandbox.LandlockReadWritePaths = slices.Clone(c.Sandbox.LandlockReadWritePaths)

	clone.FileSentry.WatchPaths = slices.Clone(c.FileSentry.WatchPaths)
	clone.FileSentry.ScanContent = cloneBoolPtr(c.FileSentry.ScanContent)
	clone.FileSentry.IgnorePatterns = slices.Clone(c.FileSentry.IgnorePatterns)

	clone.FlightRecorder.Redact = cloneBoolPtr(c.FlightRecorder.Redact)
	clone.FlightRecorder.SignCheckpoints = cloneBoolPtr(c.FlightRecorder.SignCheckpoints)

	clone.Evidence.Enabled = cloneBoolPtr(c.Evidence.Enabled)
	clone.Evidence.VerificationRequired = cloneBoolPtr(c.Evidence.VerificationRequired)
	clone.Evidence.TrustedPublicKeys = slices.Clone(c.Evidence.TrustedPublicKeys)
	if c.Evidence.Remote.Sinks != nil {
		sinks := make([]RemoteSinkConfig, len(c.Evidence.Remote.Sinks))
		for i, s := range c.Evidence.Remote.Sinks {
			sinks[i] = s
			sinks[i].RequireAck = cloneBoolPtr(s.RequireAck)
		}
		clone.Evidence.Remote.Sinks = sinks
	}

	return &clone
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
