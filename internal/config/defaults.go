// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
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
			Enabled:            ptrBool(true),
			ScanEnv:            true,
			MinEnvSecretLength: 16,
			IncludeDefaults:    ptrBool(true),
			CardBareAction:     ActionBlock,
			Patterns:           DefaultDLPPatterns(),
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
			Enabled:         true,
			Action:          ActionWarn,
			MaxScanBytes:    10 * 1024 * 1024,
			IncludeDefaults: ptrBool(true),
			Patterns:        DefaultResponsePatterns(),
		},
		Rules: Rules{
			MinConfidence:              ConfidenceMedium,
			TrustEmbeddedKeys:          true,
			AllowUnversionedBundleLoad: true,
		},
		StreamingInspection: StreamingInspection{
			Enabled:            ptrBool(true),
			MaxEventBytes:      1024 * 1024,
			MaxTotalBytes:      10 * 1024 * 1024,
			WindowBytes:        512,
			MaxEvents:          100000,
			IdleTimeoutSeconds: 60,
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
			Enabled:         false,
			Action:          ActionWarn,
			MaxGap:          DefaultMaxGap,
			TaintTTLSeconds: 900,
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
			CloseExisting: ptrBool(true),
		},
		Containment: Containment{
			DefaultDurationSeconds: 600,
			MaxDurationSeconds:     86400,
			MaxContained:           1000,
			BlockAllOnHard:         ptrBool(true),
		},
		Approvals: Approvals{
			TTLSeconds:         300,
			MaxPending:         256,
			RequirePolicyMatch: ptrBool(true),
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
		Sandbox: Sandbox{
			MaxOpenFiles:            4096,
			MaxFileSizeMB:           1024,
			GracefulShutdownSeconds: 5,
			DisableCoreDumps:        ptrBool(true),
			KillProcessTree:         ptrBool(true),
			CleanEnv:                ptrBool(true),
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
		Evidence: EvidenceConfig{
			Enabled:              ptrBool(true),
			RecordingPolicy:      EvidenceRecordingAll,
			RetentionDays:        30,
			MaxStorageBytes:      100 * 1024 * 1024,
			FsyncPolicy:          EvidenceFsyncEveryEntry,
			VerificationRequired: ptrBool(false),
			FailPolicy:           EvidenceFailWarn,
			Remote: RemoteEvidenceConfig{
				DeliveryPolicy:        "best_effort",
				MaxQueueDepth:         10000,
				MaxAttempts:           8,
				InitialBackoffMS:      250,
				MaxBackoffMS:          30000,
				RequestTimeoutSeconds: 10,
				MaxRequestBytes:       1024 * 1024,
				DrainTimeoutSeconds:   10,
				PublishCheckpoints:    ptrBool(true),
				CheckpointInterval:    1000,
			},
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
			QueueSize:  1024,
			MaxRetries: 3,
			MinLevel:   DefaultLogLevel,
		},
		HealthWatchdog: HealthWatchdog{
			Enabled:         true,
			IntervalSeconds: 2,
		},
		RuntimeLimits: RuntimeLimitsConfig{
			MaxConcurrentConnections:  2048,
			MaxConcurrentHTTPRequests: 512,
			MaxPerSessionConnections:  64,
			MaxHeaderBytes:            65536,
			ReadHeaderTimeoutSeconds:  5,
			ReadTimeoutSeconds:        15,
			WriteTimeoutSeconds:       30,
			IdleTimeoutSeconds:        120,
			ShutdownTimeoutSeconds:    5,
			MaxQueuedWork:             1024,
			MaxPendingEvidence:        10000,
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

// ApplyEvidenceOverrides applies explicit CLI evidence flags onto cfg safely.
func (c *Config) ApplyEvidenceOverrides(storagePath, signingKeyPath, failPolicy string) {
	if c == nil {
		return
	}
	if s := strings.TrimSpace(storagePath); s != "" {
		c.Evidence.StoragePath = s
		c.FlightRecorder.Dir = ""
		c.Evidence.Enabled = ptrBool(true)
		c.FlightRecorder.Enabled = true
	}
	if k := strings.TrimSpace(signingKeyPath); k != "" {
		c.Evidence.SigningKeyPath = k
		c.FlightRecorder.SigningKeyPath = ""
	}
	if fp := strings.TrimSpace(failPolicy); fp != "" {
		c.Evidence.FailPolicy = fp
	}
}

// EffectiveEvidence returns the reconciled single view of Phase 5 evidence settings
// merging canonical `evidence.*` and backward-compatible `flight_recorder.*`.
func (c *Config) EffectiveEvidence() EffectiveEvidencePolicy {
	if c == nil {
		return Defaults().EffectiveEvidence()
	}
	enabled := c.FlightRecorder.Enabled
	if c.Evidence.Enabled != nil {
		enabled = *c.Evidence.Enabled
	}
	storagePath := c.Evidence.StoragePath
	if storagePath == "" {
		storagePath = c.FlightRecorder.Dir
	}
	signingKey := c.Evidence.SigningKeyPath
	if signingKey == "" {
		signingKey = c.FlightRecorder.SigningKeyPath
	}
	verReq := c.FlightRecorder.RequireReceipts
	if c.Evidence.VerificationRequired != nil {
		verReq = *c.Evidence.VerificationRequired
	}
	recPolicy := c.Evidence.RecordingPolicy
	if recPolicy == "" {
		recPolicy = EvidenceRecordingAll
	}
	retDays := c.Evidence.RetentionDays
	if retDays == 0 {
		retDays = 30
	}
	maxBytes := c.Evidence.MaxStorageBytes
	if maxBytes == 0 {
		maxBytes = 100 * 1024 * 1024
	}
	fsync := c.Evidence.FsyncPolicy
	if fsync == "" {
		fsync = EvidenceFsyncEveryEntry
	}
	failPolicy := c.Evidence.FailPolicy
	if failPolicy == "" {
		if verReq {
			failPolicy = EvidenceFailClosed
		} else {
			failPolicy = EvidenceFailWarn
		}
	}
	ckptInterval := c.FlightRecorder.CheckpointInterval
	if ckptInterval == 0 {
		ckptInterval = 1000
	}
	maxPerFile := c.FlightRecorder.MaxEntriesPerFile
	if maxPerFile == 0 {
		maxPerFile = 10000
	}
	signCkpts := true
	if c.FlightRecorder.SignCheckpoints != nil {
		signCkpts = *c.FlightRecorder.SignCheckpoints
	}
	redact := true
	if c.FlightRecorder.Redact != nil {
		redact = *c.FlightRecorder.Redact
	}
	return EffectiveEvidencePolicy{
		Enabled:              enabled,
		StoragePath:          storagePath,
		SigningKeyPath:       signingKey,
		PublicKeyPath:        c.Evidence.PublicKeyPath,
		TrustedPublicKeys:    append([]string(nil), c.Evidence.TrustedPublicKeys...),
		RecordingPolicy:      recPolicy,
		RetentionDays:        retDays,
		MaxStorageBytes:      maxBytes,
		FsyncPolicy:          fsync,
		ExportDirectory:      c.Evidence.ExportDirectory,
		VerificationRequired: verReq,
		FailPolicy:           failPolicy,
		CheckpointInterval:   ckptInterval,
		MaxEntriesPerFile:    maxPerFile,
		SignCheckpoints:      signCkpts,
		Redact:               redact,
	}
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
	if c.DLP.MinEnvSecretLength == 0 {
		c.DLP.MinEnvSecretLength = def.DLP.MinEnvSecretLength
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
	if c.ResponseScanning.IncludeDefaults == nil {
		c.ResponseScanning.IncludeDefaults = ptrBool(true)
	}
	if *c.ResponseScanning.IncludeDefaults {
		c.ResponseScanning.Patterns = mergeResponsePatterns(def.ResponseScanning.Patterns, c.ResponseScanning.Patterns)
	}

	if c.Rules.MinConfidence == "" {
		c.Rules.MinConfidence = def.Rules.MinConfidence
	}
	if c.StreamingInspection.Enabled == nil {
		c.StreamingInspection.Enabled = ptrBool(true)
	}
	if c.StreamingInspection.Action == "" {
		c.StreamingInspection.Action = c.ResponseScanning.Action
	}
	if c.StreamingInspection.MaxEventBytes == 0 {
		c.StreamingInspection.MaxEventBytes = def.StreamingInspection.MaxEventBytes
	}
	if c.StreamingInspection.MaxTotalBytes == 0 {
		c.StreamingInspection.MaxTotalBytes = def.StreamingInspection.MaxTotalBytes
	}
	if c.StreamingInspection.WindowBytes == 0 {
		c.StreamingInspection.WindowBytes = def.StreamingInspection.WindowBytes
	}
	if c.StreamingInspection.MaxEvents == 0 {
		c.StreamingInspection.MaxEvents = def.StreamingInspection.MaxEvents
	}
	if c.StreamingInspection.IdleTimeoutSeconds == 0 {
		c.StreamingInspection.IdleTimeoutSeconds = def.StreamingInspection.IdleTimeoutSeconds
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
	if c.ToolChainDetection.TaintTTLSeconds == 0 {
		c.ToolChainDetection.TaintTTLSeconds = def.ToolChainDetection.TaintTTLSeconds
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
	if c.KillSwitch.CloseExisting == nil {
		c.KillSwitch.CloseExisting = ptrBool(true)
	}
	if c.Containment.DefaultDurationSeconds == 0 {
		c.Containment.DefaultDurationSeconds = def.Containment.DefaultDurationSeconds
	}
	if c.Containment.MaxDurationSeconds == 0 {
		c.Containment.MaxDurationSeconds = def.Containment.MaxDurationSeconds
	}
	if c.Containment.MaxContained == 0 {
		c.Containment.MaxContained = def.Containment.MaxContained
	}
	if c.Containment.BlockAllOnHard == nil {
		c.Containment.BlockAllOnHard = ptrBool(true)
	}
	if c.Approvals.TTLSeconds == 0 {
		c.Approvals.TTLSeconds = def.Approvals.TTLSeconds
	}
	if c.Approvals.MaxPending == 0 {
		c.Approvals.MaxPending = def.Approvals.MaxPending
	}
	if c.Approvals.RequirePolicyMatch == nil {
		c.Approvals.RequirePolicyMatch = ptrBool(true)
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
	if c.Sandbox.MaxOpenFiles == 0 {
		c.Sandbox.MaxOpenFiles = def.Sandbox.MaxOpenFiles
	}
	if c.Sandbox.MaxFileSizeMB == 0 {
		c.Sandbox.MaxFileSizeMB = def.Sandbox.MaxFileSizeMB
	}
	if c.Sandbox.GracefulShutdownSeconds == 0 {
		c.Sandbox.GracefulShutdownSeconds = def.Sandbox.GracefulShutdownSeconds
	}
	if c.Sandbox.DisableCoreDumps == nil {
		c.Sandbox.DisableCoreDumps = ptrBool(true)
	}
	if c.Sandbox.KillProcessTree == nil {
		c.Sandbox.KillProcessTree = ptrBool(true)
	}
	if c.Sandbox.CleanEnv == nil {
		c.Sandbox.CleanEnv = ptrBool(true)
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

	if !c.evidenceEnabledExplicit && c.Evidence.Enabled == nil {
		c.Evidence.Enabled = ptrBool(c.FlightRecorder.Enabled)
	} else if c.Evidence.Enabled != nil && !c.flightRecorderEnabledSet {
		c.FlightRecorder.Enabled = *c.Evidence.Enabled
	}
	if !c.evidenceVerificationReqSet && c.Evidence.VerificationRequired == nil {
		c.Evidence.VerificationRequired = ptrBool(c.FlightRecorder.RequireReceipts)
	} else if c.Evidence.VerificationRequired != nil && !c.flightRecorderReqReceiptsSet {
		c.FlightRecorder.RequireReceipts = *c.Evidence.VerificationRequired
	}
	if c.Evidence.RecordingPolicy == "" {
		c.Evidence.RecordingPolicy = def.Evidence.RecordingPolicy
	}
	if c.Evidence.RetentionDays == 0 {
		c.Evidence.RetentionDays = def.Evidence.RetentionDays
	}
	if c.Evidence.MaxStorageBytes == 0 {
		c.Evidence.MaxStorageBytes = def.Evidence.MaxStorageBytes
	}
	if c.Evidence.FsyncPolicy == "" {
		c.Evidence.FsyncPolicy = def.Evidence.FsyncPolicy
	}
	if c.Evidence.FailPolicy == "" {
		if c.EffectiveEvidence().VerificationRequired {
			c.Evidence.FailPolicy = EvidenceFailClosed
		} else {
			c.Evidence.FailPolicy = def.Evidence.FailPolicy
		}
	}

	if c.Evidence.Remote.DeliveryPolicy == "" && c.Evidence.Remote.Enabled {
		c.Evidence.Remote.DeliveryPolicy = def.Evidence.Remote.DeliveryPolicy
	}
	if c.Evidence.Remote.MaxQueueDepth == 0 {
		c.Evidence.Remote.MaxQueueDepth = def.Evidence.Remote.MaxQueueDepth
	}
	if c.Evidence.Remote.MaxAttempts == 0 {
		c.Evidence.Remote.MaxAttempts = def.Evidence.Remote.MaxAttempts
	}
	if c.Evidence.Remote.InitialBackoffMS == 0 {
		c.Evidence.Remote.InitialBackoffMS = def.Evidence.Remote.InitialBackoffMS
	}
	if c.Evidence.Remote.MaxBackoffMS == 0 {
		c.Evidence.Remote.MaxBackoffMS = def.Evidence.Remote.MaxBackoffMS
	}
	if c.Evidence.Remote.RequestTimeoutSeconds == 0 {
		c.Evidence.Remote.RequestTimeoutSeconds = def.Evidence.Remote.RequestTimeoutSeconds
	}
	if c.Evidence.Remote.MaxRequestBytes == 0 {
		c.Evidence.Remote.MaxRequestBytes = def.Evidence.Remote.MaxRequestBytes
	}
	if c.Evidence.Remote.DrainTimeoutSeconds == 0 {
		c.Evidence.Remote.DrainTimeoutSeconds = def.Evidence.Remote.DrainTimeoutSeconds
	}
	if c.Evidence.Remote.PublishCheckpoints == nil {
		c.Evidence.Remote.PublishCheckpoints = ptrBool(true)
	}
	if c.Evidence.Remote.CheckpointInterval == 0 {
		c.Evidence.Remote.CheckpointInterval = def.Evidence.Remote.CheckpointInterval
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
	if c.Emit.QueueSize == 0 {
		c.Emit.QueueSize = def.Emit.QueueSize
	}
	if c.Emit.MaxRetries == 0 {
		c.Emit.MaxRetries = def.Emit.MaxRetries
	}
	if c.Emit.MinLevel == "" {
		c.Emit.MinLevel = def.Emit.MinLevel
	}
	if c.Emit.Splunk.Source == "" {
		c.Emit.Splunk.Source = "watchman"
	}
	if c.Emit.Splunk.Sourcetype == "" {
		c.Emit.Splunk.Sourcetype = "watchman:telemetry"
	}
	if c.Emit.Elastic.Index == "" {
		c.Emit.Elastic.Index = "watchman-telemetry"
	}
	if c.HealthWatchdog.IntervalSeconds == 0 {
		c.HealthWatchdog.IntervalSeconds = def.HealthWatchdog.IntervalSeconds
	}
	if c.RuntimeLimits.MaxConcurrentConnections == 0 {
		c.RuntimeLimits.MaxConcurrentConnections = def.RuntimeLimits.MaxConcurrentConnections
	}
	if c.RuntimeLimits.MaxConcurrentHTTPRequests == 0 {
		c.RuntimeLimits.MaxConcurrentHTTPRequests = def.RuntimeLimits.MaxConcurrentHTTPRequests
	}
	if c.RuntimeLimits.MaxPerSessionConnections == 0 {
		c.RuntimeLimits.MaxPerSessionConnections = def.RuntimeLimits.MaxPerSessionConnections
	}
	if c.RuntimeLimits.MaxHeaderBytes == 0 {
		c.RuntimeLimits.MaxHeaderBytes = def.RuntimeLimits.MaxHeaderBytes
	}
	if c.RuntimeLimits.ReadHeaderTimeoutSeconds == 0 {
		c.RuntimeLimits.ReadHeaderTimeoutSeconds = def.RuntimeLimits.ReadHeaderTimeoutSeconds
	}
	if c.RuntimeLimits.ReadTimeoutSeconds == 0 {
		c.RuntimeLimits.ReadTimeoutSeconds = def.RuntimeLimits.ReadTimeoutSeconds
	}
	if c.RuntimeLimits.WriteTimeoutSeconds == 0 {
		c.RuntimeLimits.WriteTimeoutSeconds = def.RuntimeLimits.WriteTimeoutSeconds
	}
	if c.RuntimeLimits.IdleTimeoutSeconds == 0 {
		c.RuntimeLimits.IdleTimeoutSeconds = def.RuntimeLimits.IdleTimeoutSeconds
	}
	if c.RuntimeLimits.ShutdownTimeoutSeconds == 0 {
		c.RuntimeLimits.ShutdownTimeoutSeconds = def.RuntimeLimits.ShutdownTimeoutSeconds
	}
	if c.RuntimeLimits.MaxQueuedWork == 0 {
		c.RuntimeLimits.MaxQueuedWork = def.RuntimeLimits.MaxQueuedWork
	}
	if c.RuntimeLimits.MaxPendingEvidence == 0 {
		c.RuntimeLimits.MaxPendingEvidence = def.RuntimeLimits.MaxPendingEvidence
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

func mergeResponsePatterns(defaults, custom []ResponseScanPattern) []ResponseScanPattern {
	seen := make(map[string]int, len(custom))
	merged := make([]ResponseScanPattern, 0, len(defaults)+len(custom))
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
