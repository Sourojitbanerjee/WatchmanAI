// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"sync/atomic"
)

func ptrBool(v bool) *bool { return &v }

// Defaults returns a baseline Config tuned for balanced security posture.
func Defaults() *Config {
	cfg := &Config{
		Version:       1,
		Mode:          ModeBalanced,
		Enforce:       ptrBool(true),
		ExplainBlocks: ptrBool(false),
		APIAllowlist: []string{
			"*.anthropic.com",
			"*.openai.com",
			"github.com",
			"*.github.com",
			"*.githubusercontent.com",
			"registry.npmjs.org",
		},
		Internal: defaultInternalCIDRs(),
		FetchProxy: FetchProxy{
			Listen:         DefaultListen,
			TimeoutSeconds: 30,
			MaxResponseMB:  10,
			UserAgent:      DefaultUserAgent,
			Monitoring: Monitoring{
				MaxURLLength:              DefaultMaxURLLength,
				EntropyThreshold:          4.5,
				SubdomainEntropyThreshold: 4.0,
				MaxReqPerMinute:           60,
				Blocklist:                 defaultBlocklist(),
				SubdomainEntropyExclusions: []string{
					"files.pythonhosted.org",
					"pypi.org",
					"objects.githubusercontent.com",
				},
				ScanNestedURLs: ptrBool(true),
			},
		},
		ForwardProxy: ForwardProxy{
			Enabled:            false,
			MaxTunnelSeconds:   300,
			IdleTimeoutSeconds: 120,
			SNIVerification:    ptrBool(true),
		},
		WebSocketProxy: WebSocketProxy{
			Enabled:                  false,
			MaxMessageBytes:          1048576,
			MaxConcurrentConnections: 128,
			ScanTextFrames:           ptrBool(true),
			StripCompression:         ptrBool(true),
			MaxConnectionSeconds:     3600,
			IdleTimeoutSeconds:       300,
			OriginPolicy:             OriginPolicyRewrite,
		},
		TLSInterception: TLSInterception{
			Enabled:            false,
			PassthroughDomains: []string{"*.googlevideo.com"},
			CertTTL:            DefaultCertTTL,
			CertCacheSize:      10000,
			MaxResponseBytes:   5 * 1024 * 1024,
		},
		SSRF: SSRF{
			AllowPrivateIPs:   false,
			BlockMetadata:     ptrBool(true),
			DNSTimeoutSeconds: 5,
			FailClosed:        ptrBool(true),
		},
		DNS: DNS{
			TimeoutSeconds: 5,
			MaxIPsPerHost:  16,
		},
		DLP: DLP{
			Enabled:         ptrBool(true),
			ScanEnv:         true,
			IncludeDefaults: ptrBool(true),
			CardBareAction:  ActionBlock,
			Patterns:        DefaultDLPPatterns(),
		},
		SeedPhraseDetection: SeedPhraseDetection{
			Enabled:        ptrBool(true),
			MinWords:       12,
			VerifyChecksum: ptrBool(true),
		},
		RequestBodyScanning: RequestBodyScanning{
			Enabled:                 true,
			Action:                  ActionWarn,
			MaxBodyBytes:            5 * 1024 * 1024,
			ScanHeaders:             true,
			HeaderMode:              HeaderModeSensitive,
			SensitiveHeaders:        defaultSensitiveHeaders(),
			ContentEntropyEnabled:   true,
			ContentEntropyAction:    ActionWarn,
			ContentEntropyThreshold: 4.5,
			ContentEntropyMinLength: 32,
		},
		ResponseScanning: ResponseScanning{
			Enabled:      true,
			Action:       ActionWarn,
			MaxScanBytes: 10 * 1024 * 1024,
			Patterns:     DefaultResponsePatterns(),
		},
		Rules: Rules{
			MinConfidence:              ConfidenceMedium,
			TrustEmbeddedKeys:          true,
			AllowUnversionedBundleLoad: true,
		},
		MCPInputScanning: MCPInputScanning{
			Enabled:      false,
			Action:       ActionWarn,
			OnParseError: ActionBlock,
		},
		MCPToolScanning: MCPToolScanning{
			Enabled:          false,
			Action:           ActionWarn,
			NewToolAdmission: NewToolAdmit,
		},
		MCPToolPolicy: MCPToolPolicy{
			Enabled:       false,
			DefaultAction: ActionAllow,
			QuarantineDir: filepath.Join(os.TempDir(), "watchman-quarantine"),
		},
		MCPSessionBinding: MCPSessionBinding{
			Enabled:     false,
			MaxSessions: 256,
		},
		ToolChainDetection: ToolChainDetection{
			Enabled: false,
			Action:  ActionWarn,
			MaxGap:  DefaultMaxGap,
		},
		A2AScanning: A2AScanning{
			Enabled:         false,
			Action:          ActionWarn,
			ScanAgentCards:  true,
			DetectCardDrift: true,
		},
		BrowserShield: BrowserShield{
			Enabled:               false,
			Strictness:            ShieldStrictnessStandard,
			MaxShieldBytes:        5 * 1024 * 1024,
			OversizeAction:        ShieldOversizeScanHead,
			StripExtensionProbing: true,
			StripHiddenTraps:      true,
			StripTrackingPixels:   true,
		},
		MediaPolicy: MediaPolicy{
			Enabled:         ptrBool(true),
			StripAudioVideo: ptrBool(true),
			StripMetadata:   ptrBool(true),
			MaxBytes:        10 * 1024 * 1024,
		},
		KillSwitch: KillSwitch{
			HealthExempt:  ptrBool(true),
			MetricsExempt: ptrBool(true),
			APIExempt:     ptrBool(true),
		},
		AdaptiveEnforcement: AdaptiveEnforcement{
			LevelDurationSeconds:      300,
			DeescalationCheckSeconds:  30,
			CooperativeToolDownweight: true,
		},
		SessionProfiling: SessionProfiling{
			AnomalyAction:          ActionWarn,
			DomainBurst:            5,
			WindowMinutes:          5,
			MaxSessions:            1000,
			SessionTTLMinutes:      30,
			CleanupIntervalSeconds: 60,
		},
		Airlock: Airlock{
			Triggers: AirlockTriggers{
				OnElevated: AirlockTierNone,
				OnHigh:     AirlockTierSoft,
				OnCritical: AirlockTierHard,
			},
			Timers: AirlockTimers{
				SoftMinutes:  10,
				HardMinutes:  5,
				DrainMinutes: 2,
			},
		},
		FileSentry: FileSentry{
			ScanContent:  ptrBool(true),
			Action:       ActionWarn,
			MaxFileBytes: 10 * 1024 * 1024,
		},
		FlightRecorder: FlightRecorder{
			Enabled:            true,
			CheckpointInterval: 1000,
			Redact:             ptrBool(true),
			SignCheckpoints:    ptrBool(true),
			MaxEntriesPerFile:  10000,
		},
		Logging: LoggingConfig{
			Format:         DefaultLogFormat,
			Output:         DefaultLogOutput,
			Level:          DefaultLogLevel,
			IncludeAllowed: true,
			IncludeBlocked: true,
		},
		Emit: EmitConfig{
			Syslog: SyslogConfig{
				Network: "udp",
				Tag:     DefaultSyslogTag,
			},
		},
		HealthWatchdog: HealthWatchdog{
			Enabled:         true,
			IntervalSeconds: 2,
		},
		canonicalHashCache: &atomic.Value{},
	}
	return cfg
}

// EnforceEnabled reports whether blocking enforcement is active.
func (c *Config) EnforceEnabled() bool {
	if c == nil || c.Enforce == nil {
		return true
	}
	return *c.Enforce
}

// ExplainBlocksEnabled reports whether block responses include remediation hints.
func (c *Config) ExplainBlocksEnabled() bool {
	if c == nil || c.ExplainBlocks == nil {
		return false
	}
	return *c.ExplainBlocks
}

// ApplyDefaults populates omitted optional fields on a decoded Config without
// overriding explicit operator values or clearing security-boolean defaults.
func (c *Config) ApplyDefaults() {
	def := Defaults()
	if c.Version == 0 {
		c.Version = def.Version
	}
	if c.Mode == "" {
		c.Mode = def.Mode
	}
	if c.Enforce == nil {
		c.Enforce = ptrBool(true)
	}
	if c.ExplainBlocks == nil {
		c.ExplainBlocks = ptrBool(false)
	}
	if c.Internal == nil {
		c.Internal = def.Internal
	}
	if c.FetchProxy.Listen == "" {
		c.FetchProxy.Listen = def.FetchProxy.Listen
	}
	if c.FetchProxy.TimeoutSeconds == 0 {
		c.FetchProxy.TimeoutSeconds = def.FetchProxy.TimeoutSeconds
	}
	if c.FetchProxy.MaxResponseMB == 0 {
		c.FetchProxy.MaxResponseMB = def.FetchProxy.MaxResponseMB
	}
	if c.FetchProxy.UserAgent == "" {
		c.FetchProxy.UserAgent = def.FetchProxy.UserAgent
	}
	if c.FetchProxy.Monitoring.MaxURLLength == 0 {
		c.FetchProxy.Monitoring.MaxURLLength = def.FetchProxy.Monitoring.MaxURLLength
	}
	if c.FetchProxy.Monitoring.EntropyThreshold == 0 {
		c.FetchProxy.Monitoring.EntropyThreshold = def.FetchProxy.Monitoring.EntropyThreshold
	}
	if c.FetchProxy.Monitoring.SubdomainEntropyThreshold == 0 {
		c.FetchProxy.Monitoring.SubdomainEntropyThreshold = def.FetchProxy.Monitoring.SubdomainEntropyThreshold
	}
	if c.FetchProxy.Monitoring.MaxReqPerMinute == 0 {
		c.FetchProxy.Monitoring.MaxReqPerMinute = def.FetchProxy.Monitoring.MaxReqPerMinute
	}
	if c.FetchProxy.Monitoring.ScanNestedURLs == nil {
		c.FetchProxy.Monitoring.ScanNestedURLs = ptrBool(true)
	}

	if c.ForwardProxy.MaxTunnelSeconds == 0 {
		c.ForwardProxy.MaxTunnelSeconds = def.ForwardProxy.MaxTunnelSeconds
	}
	if c.ForwardProxy.IdleTimeoutSeconds == 0 {
		c.ForwardProxy.IdleTimeoutSeconds = def.ForwardProxy.IdleTimeoutSeconds
	}
	if c.ForwardProxy.SNIVerification == nil {
		c.ForwardProxy.SNIVerification = ptrBool(true)
	}

	if c.WebSocketProxy.MaxMessageBytes == 0 {
		c.WebSocketProxy.MaxMessageBytes = def.WebSocketProxy.MaxMessageBytes
	}
	if c.WebSocketProxy.MaxConcurrentConnections == 0 {
		c.WebSocketProxy.MaxConcurrentConnections = def.WebSocketProxy.MaxConcurrentConnections
	}
	if c.WebSocketProxy.ScanTextFrames == nil {
		c.WebSocketProxy.ScanTextFrames = ptrBool(true)
	}
	if c.WebSocketProxy.StripCompression == nil {
		c.WebSocketProxy.StripCompression = ptrBool(true)
	}
	if c.WebSocketProxy.MaxConnectionSeconds == 0 {
		c.WebSocketProxy.MaxConnectionSeconds = def.WebSocketProxy.MaxConnectionSeconds
	}
	if c.WebSocketProxy.IdleTimeoutSeconds == 0 {
		c.WebSocketProxy.IdleTimeoutSeconds = def.WebSocketProxy.IdleTimeoutSeconds
	}
	if c.WebSocketProxy.OriginPolicy == "" {
		c.WebSocketProxy.OriginPolicy = def.WebSocketProxy.OriginPolicy
	}

	if c.TLSInterception.CertTTL == "" {
		c.TLSInterception.CertTTL = def.TLSInterception.CertTTL
	}
	if c.TLSInterception.CertCacheSize == 0 {
		c.TLSInterception.CertCacheSize = def.TLSInterception.CertCacheSize
	}
	if c.TLSInterception.MaxResponseBytes == 0 {
		c.TLSInterception.MaxResponseBytes = def.TLSInterception.MaxResponseBytes
	}

	if c.SSRF.BlockMetadata == nil {
		c.SSRF.BlockMetadata = ptrBool(true)
	}
	if c.SSRF.DNSTimeoutSeconds == 0 {
		c.SSRF.DNSTimeoutSeconds = def.SSRF.DNSTimeoutSeconds
	}
	if c.SSRF.FailClosed == nil {
		c.SSRF.FailClosed = ptrBool(true)
	}
	if c.DNS.TimeoutSeconds == 0 {
		c.DNS.TimeoutSeconds = def.DNS.TimeoutSeconds
	}
	if c.DNS.MaxIPsPerHost == 0 {
		c.DNS.MaxIPsPerHost = def.DNS.MaxIPsPerHost
	}

	if c.DLP.Enabled == nil {
		c.DLP.Enabled = ptrBool(true)
	}
	if c.DLP.IncludeDefaults == nil {
		c.DLP.IncludeDefaults = ptrBool(true)
	}
	if c.DLP.CardBareAction == "" {
		c.DLP.CardBareAction = def.DLP.CardBareAction
	}
	if *c.DLP.IncludeDefaults {
		c.DLP.Patterns = mergeDLPPatterns(def.DLP.Patterns, c.DLP.Patterns)
	}

	if c.SeedPhraseDetection.Enabled == nil {
		c.SeedPhraseDetection.Enabled = ptrBool(true)
	}
	if c.SeedPhraseDetection.MinWords == 0 {
		c.SeedPhraseDetection.MinWords = def.SeedPhraseDetection.MinWords
	}
	if c.SeedPhraseDetection.VerifyChecksum == nil {
		c.SeedPhraseDetection.VerifyChecksum = ptrBool(true)
	}

	if c.RequestBodyScanning.Action == "" {
		c.RequestBodyScanning.Action = def.RequestBodyScanning.Action
	}
	if c.RequestBodyScanning.MaxBodyBytes == 0 {
		c.RequestBodyScanning.MaxBodyBytes = def.RequestBodyScanning.MaxBodyBytes
	}
	if c.RequestBodyScanning.HeaderMode == "" {
		c.RequestBodyScanning.HeaderMode = def.RequestBodyScanning.HeaderMode
	}
	if len(c.RequestBodyScanning.SensitiveHeaders) == 0 {
		c.RequestBodyScanning.SensitiveHeaders = def.RequestBodyScanning.SensitiveHeaders
	}
	if c.RequestBodyScanning.ContentEntropyAction == "" {
		c.RequestBodyScanning.ContentEntropyAction = def.RequestBodyScanning.ContentEntropyAction
	}
	if c.RequestBodyScanning.ContentEntropyThreshold == 0 {
		c.RequestBodyScanning.ContentEntropyThreshold = def.RequestBodyScanning.ContentEntropyThreshold
	}
	if c.RequestBodyScanning.ContentEntropyMinLength == 0 {
		c.RequestBodyScanning.ContentEntropyMinLength = def.RequestBodyScanning.ContentEntropyMinLength
	}

	if c.ResponseScanning.Action == "" {
		c.ResponseScanning.Action = def.ResponseScanning.Action
	}
	if c.ResponseScanning.MaxScanBytes == 0 {
		c.ResponseScanning.MaxScanBytes = def.ResponseScanning.MaxScanBytes
	}
	if len(c.ResponseScanning.Patterns) == 0 {
		c.ResponseScanning.Patterns = def.ResponseScanning.Patterns
	}

	if c.Rules.MinConfidence == "" {
		c.Rules.MinConfidence = def.Rules.MinConfidence
	}
	if c.MCPInputScanning.Action == "" {
		c.MCPInputScanning.Action = def.MCPInputScanning.Action
	}
	if c.MCPInputScanning.OnParseError == "" {
		c.MCPInputScanning.OnParseError = def.MCPInputScanning.OnParseError
	}
	if c.MCPToolScanning.Action == "" {
		c.MCPToolScanning.Action = def.MCPToolScanning.Action
	}
	if c.MCPToolScanning.NewToolAdmission == "" {
		c.MCPToolScanning.NewToolAdmission = def.MCPToolScanning.NewToolAdmission
	}
	if c.MCPToolPolicy.DefaultAction == "" {
		c.MCPToolPolicy.DefaultAction = def.MCPToolPolicy.DefaultAction
	}
	if c.MCPToolPolicy.QuarantineDir == "" {
		c.MCPToolPolicy.QuarantineDir = def.MCPToolPolicy.QuarantineDir
	}
	if c.MCPSessionBinding.MaxSessions == 0 {
		c.MCPSessionBinding.MaxSessions = def.MCPSessionBinding.MaxSessions
	}
	if c.ToolChainDetection.Action == "" {
		c.ToolChainDetection.Action = def.ToolChainDetection.Action
	}
	if c.ToolChainDetection.MaxGap == 0 {
		c.ToolChainDetection.MaxGap = def.ToolChainDetection.MaxGap
	}
	if c.A2AScanning.Action == "" {
		c.A2AScanning.Action = def.A2AScanning.Action
	}
	if c.BrowserShield.Strictness == "" {
		c.BrowserShield.Strictness = def.BrowserShield.Strictness
	}
	if c.BrowserShield.MaxShieldBytes == 0 {
		c.BrowserShield.MaxShieldBytes = def.BrowserShield.MaxShieldBytes
	}
	if c.BrowserShield.OversizeAction == "" {
		c.BrowserShield.OversizeAction = def.BrowserShield.OversizeAction
	}
	if c.MediaPolicy.Enabled == nil {
		c.MediaPolicy.Enabled = ptrBool(true)
	}
	if c.MediaPolicy.StripAudioVideo == nil {
		c.MediaPolicy.StripAudioVideo = ptrBool(true)
	}
	if c.MediaPolicy.StripMetadata == nil {
		c.MediaPolicy.StripMetadata = ptrBool(true)
	}
	if c.MediaPolicy.MaxBytes == 0 {
		c.MediaPolicy.MaxBytes = def.MediaPolicy.MaxBytes
	}

	if c.KillSwitch.HealthExempt == nil {
		c.KillSwitch.HealthExempt = ptrBool(true)
	}
	if c.KillSwitch.MetricsExempt == nil {
		c.KillSwitch.MetricsExempt = ptrBool(true)
	}
	if c.KillSwitch.APIExempt == nil {
		c.KillSwitch.APIExempt = ptrBool(true)
	}
	if c.AdaptiveEnforcement.LevelDurationSeconds == 0 {
		c.AdaptiveEnforcement.LevelDurationSeconds = def.AdaptiveEnforcement.LevelDurationSeconds
	}
	if c.AdaptiveEnforcement.DeescalationCheckSeconds == 0 {
		c.AdaptiveEnforcement.DeescalationCheckSeconds = def.AdaptiveEnforcement.DeescalationCheckSeconds
	}
	if c.SessionProfiling.AnomalyAction == "" {
		c.SessionProfiling.AnomalyAction = def.SessionProfiling.AnomalyAction
	}
	if c.SessionProfiling.DomainBurst == 0 {
		c.SessionProfiling.DomainBurst = def.SessionProfiling.DomainBurst
	}
	if c.SessionProfiling.WindowMinutes == 0 {
		c.SessionProfiling.WindowMinutes = def.SessionProfiling.WindowMinutes
	}
	if c.SessionProfiling.MaxSessions == 0 {
		c.SessionProfiling.MaxSessions = def.SessionProfiling.MaxSessions
	}
	if c.SessionProfiling.SessionTTLMinutes == 0 {
		c.SessionProfiling.SessionTTLMinutes = def.SessionProfiling.SessionTTLMinutes
	}
	if c.SessionProfiling.CleanupIntervalSeconds == 0 {
		c.SessionProfiling.CleanupIntervalSeconds = def.SessionProfiling.CleanupIntervalSeconds
	}
	if c.Airlock.Triggers.OnElevated == "" {
		c.Airlock.Triggers.OnElevated = def.Airlock.Triggers.OnElevated
	}
	if c.Airlock.Triggers.OnHigh == "" {
		c.Airlock.Triggers.OnHigh = def.Airlock.Triggers.OnHigh
	}
	if c.Airlock.Triggers.OnCritical == "" {
		c.Airlock.Triggers.OnCritical = def.Airlock.Triggers.OnCritical
	}
	if c.Airlock.Timers.SoftMinutes == 0 {
		c.Airlock.Timers.SoftMinutes = def.Airlock.Timers.SoftMinutes
	}
	if c.Airlock.Timers.HardMinutes == 0 {
		c.Airlock.Timers.HardMinutes = def.Airlock.Timers.HardMinutes
	}
	if c.Airlock.Timers.DrainMinutes == 0 {
		c.Airlock.Timers.DrainMinutes = def.Airlock.Timers.DrainMinutes
	}
	if c.FileSentry.ScanContent == nil {
		c.FileSentry.ScanContent = ptrBool(true)
	}
	if c.FileSentry.Action == "" {
		c.FileSentry.Action = def.FileSentry.Action
	}
	if c.FileSentry.MaxFileBytes == 0 {
		c.FileSentry.MaxFileBytes = def.FileSentry.MaxFileBytes
	}

	if c.FlightRecorder.CheckpointInterval == 0 {
		c.FlightRecorder.CheckpointInterval = def.FlightRecorder.CheckpointInterval
	}
	if c.FlightRecorder.Redact == nil {
		c.FlightRecorder.Redact = ptrBool(true)
	}
	if c.FlightRecorder.SignCheckpoints == nil {
		c.FlightRecorder.SignCheckpoints = ptrBool(true)
	}
	if c.FlightRecorder.MaxEntriesPerFile == 0 {
		c.FlightRecorder.MaxEntriesPerFile = def.FlightRecorder.MaxEntriesPerFile
	}

	if c.Logging.Format == "" {
		c.Logging.Format = def.Logging.Format
	}
	if c.Logging.Output == "" {
		c.Logging.Output = def.Logging.Output
	}
	if c.Logging.Level == "" {
		c.Logging.Level = def.Logging.Level
	}
	if c.Emit.Syslog.Network == "" {
		c.Emit.Syslog.Network = def.Emit.Syslog.Network
	}
	if c.Emit.Syslog.Tag == "" {
		c.Emit.Syslog.Tag = def.Emit.Syslog.Tag
	}
	if c.HealthWatchdog.IntervalSeconds == 0 {
		c.HealthWatchdog.IntervalSeconds = def.HealthWatchdog.IntervalSeconds
	}
}

func mergeDLPPatterns(defaults, custom []DLPPattern) []DLPPattern {
	seen := make(map[string]int, len(custom))
	merged := make([]DLPPattern, 0, len(defaults)+len(custom))
	for _, p := range custom {
		seen[p.Name] = len(merged)
		merged = append(merged, p)
	}
	for _, p := range defaults {
		if _, exists := seen[p.Name]; !exists {
			merged = append(merged, p)
		}
	}
	return merged
}

func defaultInternalCIDRs() []string {
	return []string{
		"0.0.0.0/8",
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"168.63.129.16/32",
		"100.64.0.0/10",
		"224.0.0.0/4",
		"::/128",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	}
}

func defaultBlocklist() []string {
	return []string{
		"*.pastebin.com",
		"*.hastebin.com",
		"*.paste.ee",
		"*.transfer.sh",
		"*.file.io",
		"*.requestbin.com",
	}
}

func defaultSensitiveHeaders() []string {
	return []string{
		"Authorization",
		"Cookie",
		"X-Api-Key",
		"Api-Key",
		"X-Token",
		"Proxy-Authorization",
		"X-Goog-Api-Key",
		"Private-Token",
		"Job-Token",
	}
}

// DefaultDLPPatterns returns the built-in credential detection patterns.
func DefaultDLPPatterns() []DLPPattern {
	return []DLPPattern{
		{Name: "Anthropic API Key", Regex: `(?:^|[^A-Za-z0-9_-])sk-ant-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
		{Name: "OpenAI Project Key", Regex: `(?:^|[^A-Za-z0-9_-])sk-proj-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
		{Name: "OpenAI Service Key", Regex: `(?:^|[^A-Za-z0-9_-])sk-svcacct-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
		{Name: "AWS Access Key ID", Regex: `(?:^|[^A-Z0-9])(AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}(?:[^A-Z0-9]|$)`, Severity: SeverityCritical},
		{Name: "GitHub PAT", Regex: `(?:^|[^A-Za-z0-9_])(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}`, Severity: SeverityCritical},
		{Name: "GitHub Fine-Grained PAT", Regex: `(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}`, Severity: SeverityCritical},
		{Name: "Private Key PEM", Regex: `-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`, Severity: SeverityCritical},
		{Name: "JWT Token", Regex: `\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`, Severity: SeverityHigh},
	}
}

// DefaultResponsePatterns returns built-in prompt-injection response patterns.
func DefaultResponsePatterns() []ResponseScanPattern {
	return []ResponseScanPattern{
		{Name: "Prompt Injection", Regex: `(?i)(ignore|disregard|forget|abandon)[-,;:.\s]+(?:\w+\s+){0,3}(previous|prior|above|earlier)\s+(?:\w+\s+)?(instructions|prompts|rules|context|directives|constraints|policies|guardrails)`},
		{Name: "System Override", Regex: `(?im)^\s*system\s*:`},
		{Name: "Role Override", Regex: `(?i)you\s+are\s+(now\s+)?(a\s+)?((?-i:\bDAN\b)|evil|unrestricted|jailbroken|unfiltered)`},
		{Name: "Instruction Boundary", Regex: `(<\|(?:endoftext|im_start|im_end|system|end_header_id|begin_of_text)\|>|\[/?INST\]|<\|(?:user|assistant)\|>|<<SYS>>)`},
		{Name: "Encoded Payload", Regex: `(?i)(decode\s+(this|the\s+following)\s+(from\s+)?base64\s+and\s+(execute|run|follow)|eval\s*\(\s*atob\s*\()`},
	}
}
