// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package config loads, defaults, validates, and hashes Watchman policies.
package config

import (
	"sync/atomic"
	"time"
)

// Operating modes for Watchman.
const (
	ModeStrict     = "strict"
	ModeBalanced   = "balanced"
	ModeAudit      = "audit"
	ModePermissive = "permissive"
)

// Action constants for scanner and policy verdicts.
const (
	ActionBlock    = "block"
	ActionRedirect = "redirect"
	ActionWarn     = "warn"
	ActionAsk      = "ask"
	ActionStrip    = "strip"
	ActionForward  = "forward"
	ActionAllow    = "allow"
	ActionDefer    = "defer"
	ActionStepUp   = "step_up"
	ActionRedact   = "redact"
)

// MCP response trust classes.
const (
	ResponseTrustUntrusted = "untrusted"
	ResponseTrustReasoning = "reasoning"
)

// New-tool admission policies for MCP tool scanning.
const (
	NewToolAdmit    = "admit"
	NewToolWithhold = "withhold"
)

// Severity constants for rules and event emission.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Confidence constants for rule bundles.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Header scanning modes for request body inspection.
const (
	HeaderModeSensitive = "sensitive"
	HeaderModeAll       = "all"
)

// Origin policy constants for WebSocket mediation.
const (
	OriginPolicyRewrite = "rewrite"
	OriginPolicyForward = "forward"
)

// DLP checksum validator identifiers.
const (
	ValidatorLuhn        = "luhn"
	ValidatorMod97       = "mod97"
	ValidatorABA         = "aba"
	ValidatorWIF         = "wif"
	ValidatorDEA         = "dea"
	ValidatorNPI         = "npi"
	ValidatorBech32      = "bech32"
	ValidatorBase58Check = "base58check"
	ValidatorEIP55       = "eip55"
	ValidatorSolana      = "solana"
)

// Browser shield constants.
const (
	ShieldStrictnessStandard = "standard"
	ShieldStrictnessStrict   = "strict"
	ShieldOversizeScanHead   = "scan_head"
	ShieldOversizeBlock      = "block"
	ShieldOversizeAllow      = "allow"
)

// Airlock lockdown tiers.
const (
	AirlockTierNone = "none"
	AirlockTierSoft = "soft"
	AirlockTierHard = "hard"
)

// Evidence recording, fsync, and persistence failure policies.
const (
	EvidenceRecordingAll            = "all"
	EvidenceRecordingSecurityEvents = "security_events"
	EvidenceRecordingBlocksOnly     = "blocks_only"
	EvidenceRecordingNone           = "none"

	EvidenceFsyncEveryEntry = "every_entry"
	EvidenceFsyncCheckpoint = "checkpoint"
	EvidenceFsyncNone       = "none"

	EvidenceFailClosed = "fail_closed"
	EvidenceFailWarn   = "warn"
)

// Operational defaults and environment variable names.
const (
	DefaultListen           = "127.0.0.1:8888"
	DefaultUserAgent        = "Watchman Fetch/1.0"
	DefaultLogFormat        = "json"
	DefaultLogOutput        = "stdout"
	DefaultLogLevel         = "info"
	DefaultMaxURLLength     = 8000
	DefaultMaxGap           = 3
	DefaultCertTTL          = "24h"
	DefaultSyslogTag        = "watchman"
	HashDefaults            = "defaults"
	WatchmanAgentHeader     = "X-Watchman-Agent"
	EnvKillSwitchAPIToken   = "WATCHMAN_KILLSWITCH_API_TOKEN" //nolint:gosec // env var name, not a credential
	MaxBestEffortHorizon    = 30 * 24 * time.Hour
	MaxConfigFileBytes      = 16 * 1024 * 1024
	MaxKillSwitchTokenBytes = 4096
)

// Warning is a non-fatal configuration diagnostic returned alongside ValidateWithWarnings.
type Warning struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// Config is the top-level Watchman policy and runtime configuration.
type Config struct {
	Version                     int                     `yaml:"version" json:"version"`
	Mode                        string                  `yaml:"mode" json:"mode"`
	Enforce                     *bool                   `yaml:"enforce" json:"enforce"`
	ExplainBlocks               *bool                   `yaml:"explain_blocks" json:"explain_blocks"`
	APIAllowlist                []string                `yaml:"api_allowlist" json:"api_allowlist"`
	TrustedDomains              []string                `yaml:"trusted_domains" json:"trusted_domains"`
	Internal                    []string                `yaml:"internal" json:"internal"`
	Suppress                    []SuppressEntry         `yaml:"suppress" json:"suppress"`
	FetchProxy                  FetchProxy              `yaml:"fetch_proxy" json:"fetch_proxy"`
	ForwardProxy                ForwardProxy            `yaml:"forward_proxy" json:"forward_proxy"`
	WebSocketProxy              WebSocketProxy          `yaml:"websocket_proxy" json:"websocket_proxy"`
	TLSInterception             TLSInterception         `yaml:"tls_interception" json:"tls_interception"`
	SSRF                        SSRF                    `yaml:"ssrf" json:"ssrf"`
	DNS                         DNS                     `yaml:"dns" json:"dns"`
	DLP                         DLP                     `yaml:"dlp" json:"dlp"`
	CanaryTokens                CanaryTokens            `yaml:"canary_tokens" json:"canary_tokens"`
	SeedPhraseDetection         SeedPhraseDetection     `yaml:"seed_phrase_detection" json:"seed_phrase_detection"`
	RequestBodyScanning         RequestBodyScanning     `yaml:"request_body_scanning" json:"request_body_scanning"`
	ResponseScanning            ResponseScanning        `yaml:"response_scanning" json:"response_scanning"`
	Rules                       Rules                   `yaml:"rules" json:"rules"`
	StreamingInspection         StreamingInspection     `yaml:"streaming_inspection" json:"streaming_inspection"`
	MCPInputScanning            MCPInputScanning        `yaml:"mcp_input_scanning" json:"mcp_input_scanning"`
	MCPToolScanning             MCPToolScanning         `yaml:"mcp_tool_scanning" json:"mcp_tool_scanning"`
	MCPToolPolicy               MCPToolPolicy           `yaml:"mcp_tool_policy" json:"mcp_tool_policy"`
	MCPSessionBinding           MCPSessionBinding       `yaml:"mcp_session_binding" json:"mcp_session_binding"`
	ToolChainDetection          ToolChainDetection      `yaml:"tool_chain_detection" json:"tool_chain_detection"`
	A2AScanning                 A2AScanning             `yaml:"a2a_scanning" json:"a2a_scanning"`
	BrowserShield               BrowserShield           `yaml:"browser_shield" json:"browser_shield"`
	MediaPolicy                 MediaPolicy             `yaml:"media_policy" json:"media_policy"`
	RequestPolicy               *RequestPolicy          `yaml:"request_policy,omitempty" json:"request_policy,omitempty"`
	KillSwitch                  KillSwitch              `yaml:"kill_switch" json:"kill_switch"`
	Containment                 Containment             `yaml:"containment" json:"containment"`
	Approvals                   Approvals               `yaml:"approvals" json:"approvals"`
	AdaptiveEnforcement         AdaptiveEnforcement     `yaml:"adaptive_enforcement" json:"adaptive_enforcement"`
	SessionProfiling            SessionProfiling        `yaml:"session_profiling" json:"session_profiling"`
	Airlock                     Airlock                 `yaml:"airlock" json:"airlock"`
	Sandbox                     Sandbox                 `yaml:"sandbox" json:"sandbox"`
	Budget                      BudgetConfig            `yaml:"budget,omitempty" json:"budget,omitempty"`
	Contract                    ContractConfig          `yaml:"contract,omitempty" json:"contract,omitempty"`
	MediationEnvelope           MediationEnvelopeConfig `yaml:"mediation_envelope,omitempty" json:"mediation_envelope,omitempty"`
	FileSentry                  FileSentry              `yaml:"file_sentry" json:"file_sentry"`
	FlightRecorder              FlightRecorder          `yaml:"flight_recorder" json:"flight_recorder"`
	Evidence                    EvidenceConfig          `yaml:"evidence" json:"evidence"`
	Logging                     LoggingConfig           `yaml:"logging" json:"-"`
	MetricsListen               string                  `yaml:"metrics_listen" json:"-"`
	MetricsTokenFile            string                  `yaml:"metrics_token_file" json:"-"`
	MetricsAllowRemote          bool                    `yaml:"metrics_allow_remote" json:"metrics_allow_remote"`
	MetricsAllowPlaintextRemote bool                    `yaml:"metrics_allow_plaintext_remote,omitempty" json:"metrics_allow_plaintext_remote,omitempty"`
	MetricsTLSCertFile          string                  `yaml:"metrics_tls_cert_file,omitempty" json:"-"`
	MetricsTLSKeyFile           string                  `yaml:"metrics_tls_key_file,omitempty" json:"-"`
	MetricsTLSClientCAFile      string                  `yaml:"metrics_tls_client_ca_file,omitempty" json:"-"`
	Emit                        EmitConfig              `yaml:"emit" json:"-"`
	HealthWatchdog              HealthWatchdog          `yaml:"health_watchdog" json:"-"`
	RuntimeLimits               RuntimeLimitsConfig     `yaml:"runtime_limits" json:"runtime_limits"`

	rawBytes                     []byte        `yaml:"-" json:"-"`
	runtimeConfigDir             string        `yaml:"-" json:"-"`
	canonicalHashCache           *atomic.Value `yaml:"-" json:"-"`
	resolvedKillSwitchAPIToken   string        `yaml:"-" json:"-"`
	killSwitchTokenResolved      bool          `yaml:"-" json:"-"`
	evidenceEnabledExplicit      bool          `yaml:"-" json:"-"`
	flightRecorderEnabledSet     bool          `yaml:"-" json:"-"`
	evidenceVerificationReqSet   bool          `yaml:"-" json:"-"`
	flightRecorderReqReceiptsSet bool          `yaml:"-" json:"-"`
}

// SuppressEntry suppresses a specific rule match on a specific path/URL pattern.
type SuppressEntry struct {
	Rule   string `yaml:"rule" json:"rule"`
	Path   string `yaml:"path" json:"path"`
	Reason string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// FetchProxy configures the /fetch mediation endpoint and shared URL scanner defaults.
type FetchProxy struct {
	Listen         string     `yaml:"listen" json:"-"`
	TimeoutSeconds int        `yaml:"timeout_seconds" json:"timeout_seconds"`
	MaxResponseMB  int        `yaml:"max_response_mb" json:"max_response_mb"`
	UserAgent      string     `yaml:"user_agent" json:"user_agent"`
	Monitoring     Monitoring `yaml:"monitoring" json:"monitoring"`
}

// Monitoring configures URL-level detection thresholds, blocklists, and exclusions.
type Monitoring struct {
	MaxURLLength               int                    `yaml:"max_url_length" json:"max_url_length"`
	EntropyThreshold           float64                `yaml:"entropy_threshold" json:"entropy_threshold"`
	SubdomainEntropyThreshold  float64                `yaml:"subdomain_entropy_threshold" json:"subdomain_entropy_threshold"`
	MaxReqPerMinute            int                    `yaml:"max_requests_per_minute" json:"max_requests_per_minute"`
	MaxDataPerMinute           int                    `yaml:"max_data_per_minute" json:"max_data_per_minute"`
	Blocklist                  []string               `yaml:"blocklist" json:"blocklist"`
	SubdomainEntropyExclusions []string               `yaml:"subdomain_entropy_exclusions" json:"subdomain_entropy_exclusions"`
	QueryEntropyExclusions     []string               `yaml:"query_entropy_exclusions" json:"query_entropy_exclusions"`
	PathEntropyExclusions      []PathEntropyExclusion `yaml:"path_entropy_exclusions" json:"path_entropy_exclusions"`
	ScanNestedURLs             *bool                  `yaml:"scan_nested_urls" json:"scan_nested_urls"`
}

// PathEntropyExclusion exempts a specific host+prefix route from URL path entropy alerts.
type PathEntropyExclusion struct {
	Host       string `yaml:"host" json:"host"`
	PathPrefix string `yaml:"path_prefix" json:"path_prefix"`
	Reason     string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// ForwardProxy configures HTTP proxy and CONNECT tunnel handling.
type ForwardProxy struct {
	Enabled                 bool   `yaml:"enabled" json:"enabled"`
	Listen                  string `yaml:"listen" json:"-"`
	MaxTunnelSeconds        int    `yaml:"max_tunnel_seconds" json:"max_tunnel_seconds"`
	IdleTimeoutSeconds      int    `yaml:"idle_timeout_seconds" json:"idle_timeout_seconds"`
	SNIVerification         *bool  `yaml:"sni_verification" json:"sni_verification"`
	SNIRequireTLS           bool   `yaml:"sni_require_tls" json:"sni_require_tls"`
	ConnectPorts            []int  `yaml:"connect_ports,omitempty" json:"connect_ports,omitempty"`
	EgressProxy             string `yaml:"egress_proxy,omitempty" json:"egress_proxy,omitempty"`
	EgressProxyAllowPrivate bool   `yaml:"egress_proxy_allow_private,omitempty" json:"egress_proxy_allow_private,omitempty"`
}

// WebSocketProxy configures bidirectional WebSocket mediation.
type WebSocketProxy struct {
	Enabled                  bool     `yaml:"enabled" json:"enabled"`
	MaxMessageBytes          int      `yaml:"max_message_bytes" json:"max_message_bytes"`
	MaxConcurrentConnections int      `yaml:"max_concurrent_connections" json:"max_concurrent_connections"`
	ScanTextFrames           *bool    `yaml:"scan_text_frames" json:"scan_text_frames"`
	AllowBinaryFrames        bool     `yaml:"allow_binary_frames" json:"allow_binary_frames"`
	ForwardCookies           bool     `yaml:"forward_cookies" json:"forward_cookies"`
	StripCompression         *bool    `yaml:"strip_compression" json:"strip_compression"`
	MaxConnectionSeconds     int      `yaml:"max_connection_seconds" json:"max_connection_seconds"`
	IdleTimeoutSeconds       int      `yaml:"idle_timeout_seconds" json:"idle_timeout_seconds"`
	OriginPolicy             string   `yaml:"origin_policy" json:"origin_policy"`
	ContentEntropyExclusions []string `yaml:"content_entropy_exclusions" json:"content_entropy_exclusions"`
}

// TLSInterception configures optional local-CA MITM inspection.
type TLSInterception struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	CACertPath         string   `yaml:"ca_cert_path" json:"-"`
	CAKeyPath          string   `yaml:"ca_key_path" json:"-"`
	PassthroughDomains []string `yaml:"passthrough_domains" json:"passthrough_domains"`
	CertTTL            string   `yaml:"cert_ttl" json:"cert_ttl"`
	CertCacheSize      int      `yaml:"cert_cache_size" json:"cert_cache_size"`
	MaxResponseBytes   int64    `yaml:"max_response_bytes" json:"max_response_bytes"`
}

// SSRF configures destination IP and metadata protection.
type SSRF struct {
	AllowPrivateIPs   bool     `yaml:"allow_private_ips" json:"allow_private_ips"`
	BlockMetadata     *bool    `yaml:"block_metadata" json:"block_metadata"`
	DNSTimeoutSeconds int      `yaml:"dns_timeout_seconds" json:"dns_timeout_seconds"`
	FailClosed        *bool    `yaml:"fail_closed" json:"fail_closed"`
	IPAllowlist       []string `yaml:"ip_allowlist" json:"ip_allowlist"`
}

// DNS configures upstream resolution controls for SSRF defense.
type DNS struct {
	Servers        []string            `yaml:"servers" json:"servers"`
	TimeoutSeconds int                 `yaml:"timeout_seconds" json:"timeout_seconds"`
	MaxIPsPerHost  int                 `yaml:"max_ips_per_host" json:"max_ips_per_host"`
	HostOverrides  map[string][]string `yaml:"host_overrides" json:"host_overrides"`
}

// DLP configures credential and secret leak detection.
type DLP struct {
	Enabled               *bool        `yaml:"enabled" json:"enabled"`
	ScanEnv               bool         `yaml:"scan_env" json:"scan_env"`
	SecretsFile           string       `yaml:"secrets_file" json:"-"`
	MinEnvSecretLength    int          `yaml:"min_env_secret_length" json:"min_env_secret_length"`
	IncludeDefaults       *bool        `yaml:"include_defaults" json:"include_defaults"`
	CardBareAction        string       `yaml:"card_bare_action" json:"card_bare_action"`
	Patterns              []DLPPattern `yaml:"patterns" json:"patterns"`
	GitHubEnterpriseHosts []string     `yaml:"github_enterprise_hosts,omitempty" json:"github_enterprise_hosts,omitempty"`
	GitLabHosts           []string     `yaml:"gitlab_hosts,omitempty" json:"gitlab_hosts,omitempty"`
}

// DLPPattern defines a custom or built-in secret detector.
type DLPPattern struct {
	Name          string   `yaml:"name" json:"name"`
	Regex         string   `yaml:"regex" json:"regex"`
	Severity      string   `yaml:"severity" json:"severity"`
	Action        string   `yaml:"action,omitempty" json:"action,omitempty"`
	Validator     string   `yaml:"validator,omitempty" json:"validator,omitempty"`
	Keywords      []string `yaml:"keywords,omitempty" json:"keywords,omitempty"`
	KeywordWindow *int     `yaml:"keyword_window,omitempty" json:"keyword_window,omitempty"`
	ExemptDomains []string `yaml:"exempt_domains,omitempty" json:"exempt_domains,omitempty"`
	Bundle        string   `yaml:"-" json:"bundle,omitempty"`
	BundleVersion string   `yaml:"-" json:"bundle_version,omitempty"`
	Compiled      bool     `yaml:"-" json:"-"`
}

// CanaryTokens configures tripwire decoy tokens.
type CanaryTokens struct {
	Enabled bool          `yaml:"enabled" json:"enabled"`
	Tokens  []CanaryToken `yaml:"tokens" json:"-"`
}

// CanaryToken is a synthetic secret value and optional environment variable binding.
type CanaryToken struct {
	Name   string `yaml:"name" json:"name"`
	Value  string `yaml:"value" json:"-"`
	EnvVar string `yaml:"env_var,omitempty" json:"env_var,omitempty"`
}

// SeedPhraseDetection configures BIP-39 mnemonic detection.
type SeedPhraseDetection struct {
	Enabled        *bool `yaml:"enabled" json:"enabled"`
	MinWords       int   `yaml:"min_words" json:"min_words"`
	VerifyChecksum *bool `yaml:"verify_checksum" json:"verify_checksum"`
}

// RequestBodyScanning configures outbound HTTP request header and body DLP/entropy scanning.
type RequestBodyScanning struct {
	Enabled                  bool     `yaml:"enabled" json:"enabled"`
	Action                   string   `yaml:"action" json:"action"`
	MaxBodyBytes             int64    `yaml:"max_body_bytes" json:"max_body_bytes"`
	ScanHeaders              bool     `yaml:"scan_headers" json:"scan_headers"`
	HeaderMode               string   `yaml:"header_mode" json:"header_mode"`
	SensitiveHeaders         []string `yaml:"sensitive_headers" json:"sensitive_headers"`
	ContentEntropyEnabled    bool     `yaml:"content_entropy_enabled" json:"content_entropy_enabled"`
	ContentEntropyAction     string   `yaml:"content_entropy_action" json:"content_entropy_action"`
	ContentEntropyThreshold  float64  `yaml:"content_entropy_threshold" json:"content_entropy_threshold"`
	ContentEntropyMinLength  int      `yaml:"content_entropy_min_length" json:"content_entropy_min_length"`
	ContentEntropyExclusions []string `yaml:"content_entropy_exclusions" json:"content_entropy_exclusions"`
}

// ResponseScanning configures prompt injection scanning on inbound content.
type ResponseScanning struct {
	Enabled         bool                  `yaml:"enabled" json:"enabled"`
	Action          string                `yaml:"action" json:"action"`
	MaxScanBytes    int64                 `yaml:"max_scan_bytes" json:"max_scan_bytes"`
	IncludeDefaults *bool                 `yaml:"include_defaults" json:"include_defaults"`
	Patterns        []ResponseScanPattern `yaml:"patterns" json:"patterns"`
	ExemptDomains   []string              `yaml:"exempt_domains,omitempty" json:"exempt_domains,omitempty"`
}

// ResponseScanPattern defines a prompt-injection detection pattern.
type ResponseScanPattern struct {
	Name          string `yaml:"name" json:"name"`
	Regex         string `yaml:"regex" json:"regex"`
	Action        string `yaml:"action,omitempty" json:"action,omitempty"`
	Bundle        string `yaml:"-" json:"bundle,omitempty"`
	BundleVersion string `yaml:"-" json:"bundle_version,omitempty"`
	Compiled      bool   `yaml:"-" json:"-"`
}

// Rules configures external signed rule bundle loading.
type Rules struct {
	RulesDir                   string       `yaml:"rules_dir" json:"-"`
	MinConfidence              string       `yaml:"min_confidence" json:"min_confidence"`
	IncludeExperimental        bool         `yaml:"include_experimental" json:"include_experimental"`
	AllowDegraded              bool         `yaml:"allow_degraded" json:"allow_degraded"`
	TrustEmbeddedKeys          bool         `yaml:"trust_embedded_keys" json:"trust_embedded_keys"`
	AllowUnversionedBundleLoad bool         `yaml:"allow_unversioned_bundle_load" json:"allow_unversioned_bundle_load"`
	Disabled                   []string     `yaml:"disabled" json:"disabled"`
	TrustedKeys                []TrustedKey `yaml:"trusted_keys" json:"trusted_keys"`
}

// TrustedKey identifies an Ed25519 public key trusted to verify rule bundles.
type TrustedKey struct {
	Name      string `yaml:"name" json:"name"`
	PublicKey string `yaml:"public_key" json:"public_key"`
	Tier      string `yaml:"tier,omitempty" json:"tier,omitempty"`
}

// StreamingInspection configures bounded rolling inspection of streaming HTTP
// SSE responses, MCP SSE and WebSocket messages. Action defaults to the
// response_scanning.action when empty.
type StreamingInspection struct {
	Enabled            *bool  `yaml:"enabled" json:"enabled"`
	Action             string `yaml:"action,omitempty" json:"action,omitempty"`
	MaxEventBytes      int64  `yaml:"max_event_bytes" json:"max_event_bytes"`
	MaxTotalBytes      int64  `yaml:"max_total_bytes" json:"max_total_bytes"`
	WindowBytes        int    `yaml:"window_bytes" json:"window_bytes"`
	MaxEvents          int    `yaml:"max_events" json:"max_events"`
	IdleTimeoutSeconds int    `yaml:"idle_timeout_seconds" json:"idle_timeout_seconds"`
}

// MCPInputScanning configures outbound MCP request argument scanning.
type MCPInputScanning struct {
	Enabled                bool   `yaml:"enabled" json:"enabled"`
	Action                 string `yaml:"action" json:"action"`
	OnParseError           string `yaml:"on_parse_error" json:"on_parse_error"`
	ResponseTimeoutSeconds int    `yaml:"response_timeout_seconds,omitempty" json:"response_timeout_seconds,omitempty"`
	ProtectControlFiles    *bool  `yaml:"protect_control_files,omitempty" json:"protect_control_files,omitempty"`
}

// MCPToolScanning configures MCP tool listing and response inspection.
type MCPToolScanning struct {
	Enabled             bool   `yaml:"enabled" json:"enabled"`
	Action              string `yaml:"action" json:"action"`
	NewToolAdmission    string `yaml:"new_tool_admission" json:"new_tool_admission"`
	DetectDrift         bool   `yaml:"detect_drift" json:"detect_drift"`
	PersistBaseline     bool   `yaml:"persist_baseline,omitempty" json:"persist_baseline,omitempty"`
	BaselineHMACKeyFile string `yaml:"baseline_hmac_key_file,omitempty" json:"-"`
}

// MCPToolPolicy configures allow/deny/ask rules per MCP tool.
type MCPToolPolicy struct {
	Enabled       bool             `yaml:"enabled" json:"enabled"`
	DefaultAction string           `yaml:"default_action" json:"default_action"`
	QuarantineDir string           `yaml:"quarantine_dir" json:"-"`
	Rules         []ToolPolicyRule `yaml:"rules" json:"rules"`
}

// ToolPolicyRule defines a single MCP tool policy match.
type ToolPolicyRule struct {
	Tool       string   `yaml:"tool" json:"tool"`
	ArgPattern string   `yaml:"arg_pattern,omitempty" json:"arg_pattern,omitempty"`
	ArgKey     string   `yaml:"arg_key,omitempty" json:"arg_key,omitempty"`
	ArgType    string   `yaml:"arg_type,omitempty" json:"arg_type,omitempty"`
	ArgValueIn []string `yaml:"arg_value_in,omitempty" json:"arg_value_in,omitempty"`
	Action     string   `yaml:"action" json:"action"`
	Reason     string   `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// MCPSessionBinding binds MCP sessions to caller identities and limits.
type MCPSessionBinding struct {
	Enabled           bool   `yaml:"enabled" json:"enabled"`
	MaxSessions       int    `yaml:"max_sessions" json:"max_sessions"`
	UnknownToolAction string `yaml:"unknown_tool_action,omitempty" json:"unknown_tool_action,omitempty"`
	NoBaselineAction  string `yaml:"no_baseline_action,omitempty" json:"no_baseline_action,omitempty"`
}

// ToolChainDetection configures multi-step tool sequence anomaly detection.
type ToolChainDetection struct {
	Enabled         bool           `yaml:"enabled" json:"enabled"`
	Action          string         `yaml:"action" json:"action"`
	MaxGap          int            `yaml:"max_gap" json:"max_gap"`
	TaintTTLSeconds int            `yaml:"taint_ttl_seconds,omitempty" json:"taint_ttl_seconds,omitempty"`
	Patterns        []ChainPattern `yaml:"patterns" json:"patterns"`
}

// ChainPattern defines a forbidden or high-risk sequence of tool invocations.
type ChainPattern struct {
	Name     string   `yaml:"name" json:"name"`
	Sequence []string `yaml:"sequence" json:"sequence"`
	Severity string   `yaml:"severity" json:"severity"`
	Action   string   `yaml:"action,omitempty" json:"action,omitempty"`
}

// A2AScanning configures Agent-to-Agent protocol inspection.
type A2AScanning struct {
	Enabled         bool   `yaml:"enabled" json:"enabled"`
	Action          string `yaml:"action" json:"action"`
	ScanAgentCards  bool   `yaml:"scan_agent_cards" json:"scan_agent_cards"`
	DetectCardDrift bool   `yaml:"detect_card_drift" json:"detect_card_drift"`
}

// BrowserShield configures HTML/browser response sanitization.
type BrowserShield struct {
	Enabled               bool     `yaml:"enabled" json:"enabled"`
	Strictness            string   `yaml:"strictness" json:"strictness"`
	MaxShieldBytes        int64    `yaml:"max_shield_bytes" json:"max_shield_bytes"`
	OversizeAction        string   `yaml:"oversize_action" json:"oversize_action"`
	StripExtensionProbing bool     `yaml:"strip_extension_probing" json:"strip_extension_probing"`
	StripHiddenTraps      bool     `yaml:"strip_hidden_traps" json:"strip_hidden_traps"`
	StripTrackingPixels   bool     `yaml:"strip_tracking_pixels" json:"strip_tracking_pixels"`
	ExemptDomains         []string `yaml:"exempt_domains" json:"exempt_domains"`
}

// MediaPolicy configures multimodal media stripping and limits.
type MediaPolicy struct {
	Enabled         *bool    `yaml:"enabled" json:"enabled"`
	StripAudioVideo *bool    `yaml:"strip_audio_video" json:"strip_audio_video"`
	StripMetadata   *bool    `yaml:"strip_metadata" json:"strip_metadata"`
	AllowedTypes    []string `yaml:"allowed_types" json:"allowed_types"`
	MaxBytes        int64    `yaml:"max_bytes" json:"max_bytes"`
}

// RequestPolicy configures declarative HTTP route/operation policy rules.
type RequestPolicy struct {
	Enabled               bool                `yaml:"enabled" json:"enabled"`
	OnParseError          string              `yaml:"on_parse_error,omitempty" json:"on_parse_error,omitempty"`
	OnOpaqueOperation     string              `yaml:"on_opaque_operation,omitempty" json:"on_opaque_operation,omitempty"`
	OnUndecodableEncoding string              `yaml:"on_undecodable_encoding,omitempty" json:"on_undecodable_encoding,omitempty"`
	Rules                 []RequestPolicyRule `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// RequestPolicyRule matches HTTP routes and optional GraphQL/JSON discriminators.
type RequestPolicyRule struct {
	Name                string             `yaml:"name" json:"name"`
	Route               RequestPolicyRoute `yaml:"route" json:"route"`
	Action              string             `yaml:"action" json:"action"`
	Reason              string             `yaml:"reason,omitempty" json:"reason,omitempty"`
	Shadow              bool               `yaml:"shadow,omitempty" json:"shadow,omitempty"`
	GraphQLOperation    string             `yaml:"graphql_operation,omitempty" json:"graphql_operation,omitempty"`
	GraphQLFieldPattern string             `yaml:"graphql_field_pattern,omitempty" json:"graphql_field_pattern,omitempty"`
	DiscriminatorField  string             `yaml:"discriminator_field,omitempty" json:"discriminator_field,omitempty"`
	DiscriminatorValues []string           `yaml:"discriminator_values,omitempty" json:"discriminator_values,omitempty"`
}

// RequestPolicyRoute selects host, HTTP method, path, and content type.
type RequestPolicyRoute struct {
	Hosts       []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	Methods     []string `yaml:"methods,omitempty" json:"methods,omitempty"`
	PathPrefix  string   `yaml:"path_prefix,omitempty" json:"path_prefix,omitempty"`
	PathPattern string   `yaml:"path_pattern,omitempty" json:"path_pattern,omitempty"`
	ContentType string   `yaml:"content_type,omitempty" json:"content_type,omitempty"`
}

// APIPrincipal defines a named, role-scoped credential for the Admin API.
type APIPrincipal struct {
	Name          string `yaml:"name" json:"name"`
	Role          string `yaml:"role" json:"role"` // "viewer", "operator", "approver", "admin"
	Token         string `yaml:"token,omitempty" json:"-"`
	TokenFile     string `yaml:"token_file,omitempty" json:"-"`
	resolvedToken string `yaml:"-" json:"-"`
	tokenResolved bool   `yaml:"-" json:"-"`
}

// ResolvedToken returns the resolved bearer token for this principal.
func (p APIPrincipal) ResolvedToken() string {
	if p.tokenResolved {
		return p.resolvedToken
	}
	return p.Token
}

// Role constants for RBAC on the Admin API.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleApprover = "approver"
	RoleAdmin    = "admin"
)

// KillSwitch configures emergency deny-all controls.
type KillSwitch struct {
	Enabled              bool           `yaml:"enabled" json:"enabled"`
	Listen               string         `yaml:"listen" json:"-"`
	SentinelFile         string         `yaml:"sentinel_file" json:"-"`
	APIToken             string         `yaml:"api_token" json:"-"`
	APITokenFile         string         `yaml:"api_token_file" json:"-"`
	Principals           []APIPrincipal `yaml:"principals,omitempty" json:"-"`
	TLSCertFile          string         `yaml:"tls_cert_file,omitempty" json:"-"`
	TLSKeyFile           string         `yaml:"tls_key_file,omitempty" json:"-"`
	TLSClientCAFile      string         `yaml:"tls_client_ca_file,omitempty" json:"-"`
	AllowPlaintextRemote bool           `yaml:"allow_plaintext_remote,omitempty" json:"allow_plaintext_remote,omitempty"`
	AllowedHosts         []string       `yaml:"allowed_hosts,omitempty" json:"allowed_hosts,omitempty"`
	AllowedOrigins       []string       `yaml:"allowed_origins,omitempty" json:"allowed_origins,omitempty"`
	Message              string         `yaml:"message" json:"message"`
	HealthExempt         *bool          `yaml:"health_exempt" json:"health_exempt"`
	MetricsExempt        *bool          `yaml:"metrics_exempt" json:"metrics_exempt"`
	APIExempt            *bool          `yaml:"api_exempt" json:"api_exempt"`
	CloseExisting        *bool          `yaml:"close_existing,omitempty" json:"close_existing,omitempty"`
	AllowlistCIDRs       []string       `yaml:"allowlist_cidrs" json:"allowlist_cidrs"`
}

// Containment configures runtime per-session and per-agent containment.
type Containment struct {
	Enabled                bool     `yaml:"enabled" json:"enabled"`
	DefaultDurationSeconds int      `yaml:"default_duration_seconds,omitempty" json:"default_duration_seconds,omitempty"`
	MaxDurationSeconds     int      `yaml:"max_duration_seconds,omitempty" json:"max_duration_seconds,omitempty"`
	MaxContained           int      `yaml:"max_contained,omitempty" json:"max_contained,omitempty"`
	BlockAllOnHard         *bool    `yaml:"block_all_on_hard,omitempty" json:"block_all_on_hard,omitempty"`
	SessionRefOnlyRelease  bool     `yaml:"session_ref_only_release,omitempty" json:"session_ref_only_release,omitempty"`
	ProhibitedActions      []string `yaml:"prohibited_actions,omitempty" json:"prohibited_actions,omitempty"`
}

// Approvals configures single-use bounded human/admin approval enforcement.
type Approvals struct {
	Enabled             bool   `yaml:"enabled" json:"enabled"`
	TTLSeconds          int    `yaml:"ttl_seconds,omitempty" json:"ttl_seconds,omitempty"`
	MaxPending          int    `yaml:"max_pending,omitempty" json:"max_pending,omitempty"`
	StateFile           string `yaml:"state_file,omitempty" json:"-"`
	StateHMACKeyFile    string `yaml:"state_hmac_key_file,omitempty" json:"-"`
	RequireDualControl  bool   `yaml:"require_dual_control,omitempty" json:"require_dual_control,omitempty"`
	RequirePolicyMatch  *bool  `yaml:"require_policy_match,omitempty" json:"require_policy_match,omitempty"`
	AllowInteractiveTTY bool   `yaml:"allow_interactive_tty,omitempty" json:"allow_interactive_tty,omitempty"`
}

// AdaptiveEnforcement configures automatic session escalation/de-escalation.
type AdaptiveEnforcement struct {
	Enabled                   bool `yaml:"enabled" json:"enabled"`
	LevelDurationSeconds      int  `yaml:"level_duration_seconds" json:"level_duration_seconds"`
	DeescalationCheckSeconds  int  `yaml:"deescalation_check_seconds" json:"deescalation_check_seconds"`
	CooperativeToolDownweight bool `yaml:"cooperative_tool_downweight" json:"cooperative_tool_downweight"`
}

// SessionProfiling configures per-session behavioral burst thresholds.
type SessionProfiling struct {
	Enabled                bool   `yaml:"enabled" json:"enabled"`
	AnomalyAction          string `yaml:"anomaly_action" json:"anomaly_action"`
	DomainBurst            int    `yaml:"domain_burst" json:"domain_burst"`
	WindowMinutes          int    `yaml:"window_minutes" json:"window_minutes"`
	MaxSessions            int    `yaml:"max_sessions" json:"max_sessions"`
	SessionTTLMinutes      int    `yaml:"session_ttl_minutes" json:"session_ttl_minutes"`
	CleanupIntervalSeconds int    `yaml:"cleanup_interval_seconds" json:"cleanup_interval_seconds"`
}

// Airlock configures automatic session lockdown tiers.
type Airlock struct {
	Enabled  bool            `yaml:"enabled" json:"enabled"`
	Triggers AirlockTriggers `yaml:"triggers" json:"triggers"`
	Timers   AirlockTimers   `yaml:"timers" json:"timers"`
}

// AirlockTriggers maps severity levels to airlock lockdown tiers.
type AirlockTriggers struct {
	OnElevated string `yaml:"on_elevated" json:"on_elevated"`
	OnHigh     string `yaml:"on_high" json:"on_high"`
	OnCritical string `yaml:"on_critical" json:"on_critical"`
}

// AirlockTimers configures lockdown durations.
type AirlockTimers struct {
	SoftMinutes  int `yaml:"soft_minutes" json:"soft_minutes"`
	HardMinutes  int `yaml:"hard_minutes" json:"hard_minutes"`
	DrainMinutes int `yaml:"drain_minutes" json:"drain_minutes"`
}

// Sandbox network modes. Inherit preserves existing behavior; deny applies an
// OS-enforced child network block (macOS Seatbelt or Linux network namespace)
// and fails closed when the platform or privilege does not permit it.
const (
	SandboxNetworkInherit = "inherit"
	SandboxNetworkDeny    = "deny"
)

// Sandbox configures OS-level child process containment and resource limits.
type Sandbox struct {
	Enabled                 bool     `yaml:"enabled" json:"enabled"`
	NetworkMode             string   `yaml:"network_mode,omitempty" json:"network_mode,omitempty"`
	Strict                  bool     `yaml:"strict" json:"strict"`
	BestEffort              bool     `yaml:"best_effort" json:"best_effort"`
	BestEffortReason        string   `yaml:"best_effort_reason" json:"-"`
	BestEffortExpiry        string   `yaml:"best_effort_expiry" json:"-"`
	Workspace               string   `yaml:"workspace,omitempty" json:"-"`
	MaxOpenFiles            int      `yaml:"max_open_files,omitempty" json:"max_open_files,omitempty"`
	MaxMemoryMB             int      `yaml:"max_memory_mb,omitempty" json:"max_memory_mb,omitempty"`
	MaxFileSizeMB           int      `yaml:"max_file_size_mb,omitempty" json:"max_file_size_mb,omitempty"`
	GracefulShutdownSeconds int      `yaml:"graceful_shutdown_seconds,omitempty" json:"graceful_shutdown_seconds,omitempty"`
	DisableCoreDumps        *bool    `yaml:"disable_core_dumps,omitempty" json:"disable_core_dumps,omitempty"`
	KillProcessTree         *bool    `yaml:"kill_process_tree,omitempty" json:"kill_process_tree,omitempty"`
	CleanEnv                *bool    `yaml:"clean_env,omitempty" json:"clean_env,omitempty"`
	Landlock                bool     `yaml:"landlock,omitempty" json:"landlock,omitempty"`
	Seccomp                 bool     `yaml:"seccomp,omitempty" json:"seccomp,omitempty"`
	LandlockReadOnlyPaths   []string `yaml:"landlock_read_only_paths,omitempty" json:"-"`
	LandlockReadWritePaths  []string `yaml:"landlock_read_write_paths,omitempty" json:"-"`
}

// BudgetConfig configures per-agent and per-session Denial-of-Wallet caps and
// runaway identical tool-call circuit breakers.
type BudgetConfig struct {
	Enabled               bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	MaxRequestsPerSession int     `yaml:"max_requests_per_session,omitempty" json:"max_requests_per_session,omitempty"`
	MaxToolCallsPerMin    int     `yaml:"max_tool_calls_per_min,omitempty" json:"max_tool_calls_per_min,omitempty"`
	MaxEstimatedTokens    int64   `yaml:"max_estimated_tokens,omitempty" json:"max_estimated_tokens,omitempty"`
	MaxCostUSD            float64 `yaml:"max_cost_usd,omitempty" json:"max_cost_usd,omitempty"`
	WarnThresholdPercent  int     `yaml:"warn_threshold_percent,omitempty" json:"warn_threshold_percent,omitempty"`
	MaxIdenticalToolCalls int     `yaml:"max_identical_tool_calls,omitempty" json:"max_identical_tool_calls,omitempty"`
	LoopWindowSeconds     int     `yaml:"loop_window_seconds,omitempty" json:"loop_window_seconds,omitempty"`
	Action                string  `yaml:"action,omitempty" json:"action,omitempty"`
}

// ContractConfig configures optional enforcement against a signed Learn-and-Lock
// behavioral contract file.
type ContractConfig struct {
	Enabled       bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Path          string `yaml:"path,omitempty" json:"-"`
	PublicKeyPath string `yaml:"public_key_path,omitempty" json:"-"`
	Action        string `yaml:"action,omitempty" json:"action,omitempty"`
}

// MediationEnvelopeConfig configures RFC 8941 Watchman-Mediation outbound attestation headers.
type MediationEnvelopeConfig struct {
	Enabled        bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Sign           bool   `yaml:"sign,omitempty" json:"sign,omitempty"`
	SigningKeyPath string `yaml:"signing_key_path,omitempty" json:"-"`
}

// FileSentry configures filesystem write monitoring for agent subprocesses.
type FileSentry struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	BestEffort     bool     `yaml:"best_effort" json:"best_effort"`
	WatchPaths     []string `yaml:"watch_paths" json:"-"`
	ScanContent    *bool    `yaml:"scan_content" json:"scan_content"`
	IgnorePatterns []string `yaml:"ignore_patterns" json:"ignore_patterns"`
	Action         string   `yaml:"action" json:"action"`
	MaxFileBytes   int64    `yaml:"max_file_bytes" json:"max_file_bytes"`
}

// FlightRecorder configures signed, hash-chained security action receipts.
type FlightRecorder struct {
	Enabled            bool   `yaml:"enabled" json:"enabled"`
	Dir                string `yaml:"dir" json:"-"`
	SigningKeyPath     string `yaml:"signing_key_path" json:"-"`
	RequireReceipts    bool   `yaml:"require_receipts" json:"require_receipts"`
	CheckpointInterval int    `yaml:"checkpoint_interval" json:"checkpoint_interval"`
	Redact             *bool  `yaml:"redact" json:"redact"`
	SignCheckpoints    *bool  `yaml:"sign_checkpoints" json:"sign_checkpoints"`
	MaxEntriesPerFile  int    `yaml:"max_entries_per_file" json:"max_entries_per_file"`
}

// EvidenceConfig configures Watchman's Phase 5 verifiable receipt generation,
// durable hash-chained flight recorder storage, retention, fsync, and export.
type EvidenceConfig struct {
	Enabled              *bool                `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	StoragePath          string               `yaml:"storage_path,omitempty" json:"-"`
	SigningKeyPath       string               `yaml:"signing_key_path,omitempty" json:"-"`
	PublicKeyPath        string               `yaml:"public_key_path,omitempty" json:"-"`
	TrustedPublicKeys    []string             `yaml:"trusted_public_keys,omitempty" json:"-"`
	RecordingPolicy      string               `yaml:"recording_policy,omitempty" json:"recording_policy,omitempty"`
	RetentionDays        int                  `yaml:"retention_days,omitempty" json:"retention_days,omitempty"`
	MaxStorageBytes      int64                `yaml:"maximum_storage_bytes,omitempty" json:"maximum_storage_bytes,omitempty"`
	FsyncPolicy          string               `yaml:"fsync_policy,omitempty" json:"fsync_policy,omitempty"`
	ExportDirectory      string               `yaml:"export_directory,omitempty" json:"-"`
	VerificationRequired *bool                `yaml:"verification_required,omitempty" json:"verification_required,omitempty"`
	FailPolicy           string               `yaml:"fail_policy,omitempty" json:"fail_policy,omitempty"`
	Remote               RemoteEvidenceConfig `yaml:"remote,omitempty" json:"remote,omitempty"`
}

// RemoteEvidenceConfig configures authenticated forwarding of recorded evidence
// to independent remote destinations.
type RemoteEvidenceConfig struct {
	Enabled               bool               `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	DeliveryPolicy        string             `yaml:"delivery_policy,omitempty" json:"delivery_policy,omitempty"`
	QueueDir              string             `yaml:"queue_dir,omitempty" json:"-"`
	MaxQueueDepth         int                `yaml:"max_queue_depth,omitempty" json:"max_queue_depth,omitempty"`
	MaxAttempts           int                `yaml:"max_attempts,omitempty" json:"max_attempts,omitempty"`
	InitialBackoffMS      int                `yaml:"initial_backoff_ms,omitempty" json:"initial_backoff_ms,omitempty"`
	MaxBackoffMS          int                `yaml:"max_backoff_ms,omitempty" json:"max_backoff_ms,omitempty"`
	RequestTimeoutSeconds int                `yaml:"request_timeout_seconds,omitempty" json:"request_timeout_seconds,omitempty"`
	MaxRequestBytes       int64              `yaml:"max_request_bytes,omitempty" json:"max_request_bytes,omitempty"`
	DrainTimeoutSeconds   int                `yaml:"drain_timeout_seconds,omitempty" json:"drain_timeout_seconds,omitempty"`
	PublishCheckpoints    *bool              `yaml:"publish_checkpoints,omitempty" json:"publish_checkpoints,omitempty"`
	CheckpointInterval    int                `yaml:"checkpoint_interval,omitempty" json:"checkpoint_interval,omitempty"`
	AllowPrivateNetworks  bool               `yaml:"allow_private_networks,omitempty" json:"allow_private_networks,omitempty"`
	AllowInsecureHTTP     bool               `yaml:"allow_insecure_http,omitempty" json:"allow_insecure_http,omitempty"`
	CAFile                string             `yaml:"ca_file,omitempty" json:"-"`
	Sinks                 []RemoteSinkConfig `yaml:"sinks,omitempty" json:"sinks,omitempty"`
}

// RemoteSinkConfig configures one remote evidence destination.
type RemoteSinkConfig struct {
	Name               string `yaml:"name" json:"name"`
	Type               string `yaml:"type" json:"type"`
	URL                string `yaml:"url" json:"url"`
	TokenFile          string `yaml:"token_file,omitempty" json:"-"`
	AWSCredentialsFile string `yaml:"aws_credentials_file,omitempty" json:"-"`
	RequireAck         *bool  `yaml:"require_ack,omitempty" json:"require_ack,omitempty"`
}

// EffectiveEvidencePolicy represents the unified resolved evidence configuration
// reconciling `evidence` and legacy `flight_recorder` fields without conflicts.
type EffectiveEvidencePolicy struct {
	Enabled              bool
	StoragePath          string
	SigningKeyPath       string
	PublicKeyPath        string
	TrustedPublicKeys    []string
	RecordingPolicy      string
	RetentionDays        int
	MaxStorageBytes      int64
	FsyncPolicy          string
	ExportDirectory      string
	VerificationRequired bool
	FailPolicy           string
	CheckpointInterval   int
	MaxEntriesPerFile    int
	SignCheckpoints      bool
	Redact               bool
}

// LoggingConfig configures structured runtime and audit logging.
type LoggingConfig struct {
	Format         string `yaml:"format"`
	Output         string `yaml:"output"`
	File           string `yaml:"file"`
	Level          string `yaml:"level"`
	IncludeAllowed bool   `yaml:"include_allowed"`
	IncludeBlocked bool   `yaml:"include_blocked"`
}

// EmitConfig configures asynchronous telemetry and audit event exporters.
type EmitConfig struct {
	Webhook    WebhookConfig `yaml:"webhook"`
	Syslog     SyslogConfig  `yaml:"syslog"`
	Splunk     SplunkConfig  `yaml:"splunk"`
	Elastic    ElasticConfig `yaml:"elastic"`
	OTLP       OTLPConfig    `yaml:"otlp"`
	QueueSize  int           `yaml:"queue_size"`
	MaxRetries int           `yaml:"max_retries"`
	MinLevel   string        `yaml:"min_level"`
}

// WebhookConfig configures generic authenticated HTTPS webhook emission.
type WebhookConfig struct {
	Enabled   bool   `yaml:"enabled"`
	URL       string `yaml:"url"`
	TokenFile string `yaml:"token_file,omitempty"`
	CAFile    string `yaml:"ca_file,omitempty"`
}

// SyslogConfig configures RFC 5424 syslog event emission.
type SyslogConfig struct {
	Enabled bool   `yaml:"enabled"`
	Network string `yaml:"network"`
	Address string `yaml:"address"`
	Tag     string `yaml:"tag"`
	TLS     bool   `yaml:"tls"`
	CAFile  string `yaml:"ca_file,omitempty"`
}

// SplunkConfig configures Splunk HTTP Event Collector emission.
type SplunkConfig struct {
	Enabled    bool   `yaml:"enabled"`
	URL        string `yaml:"url"`
	TokenFile  string `yaml:"token_file,omitempty"`
	Index      string `yaml:"index,omitempty"`
	Source     string `yaml:"source,omitempty"`
	Sourcetype string `yaml:"sourcetype,omitempty"`
	CAFile     string `yaml:"ca_file,omitempty"`
}

// ElasticConfig configures Elastic-compatible bulk ingestion emission.
type ElasticConfig struct {
	Enabled   bool   `yaml:"enabled"`
	URL       string `yaml:"url"`
	TokenFile string `yaml:"token_file,omitempty"`
	Index     string `yaml:"index,omitempty"`
	CAFile    string `yaml:"ca_file,omitempty"`
}

// OTLPConfig configures native OpenTelemetry OTLP/HTTP JSON log and metric export.
type OTLPConfig struct {
	Enabled              bool   `yaml:"enabled"`
	Endpoint             string `yaml:"endpoint"`
	TokenFile            string `yaml:"token_file,omitempty"`
	CAFile               string `yaml:"ca_file,omitempty"`
	ServiceName          string `yaml:"service_name,omitempty"`
	TimeoutSeconds       int    `yaml:"timeout_seconds,omitempty"`
	AllowPrivateNetworks bool   `yaml:"allow_private_networks,omitempty"`
}

// HealthWatchdog configures internal runtime health monitoring.
type HealthWatchdog struct {
	Enabled         bool `yaml:"enabled"`
	IntervalSeconds int  `yaml:"interval_seconds"`
}

// RuntimeLimitsConfig bounds concurrent connections, HTTP requests, headers, timeouts, and queues.
type RuntimeLimitsConfig struct {
	MaxConcurrentConnections  int `yaml:"max_concurrent_connections" json:"max_concurrent_connections"`
	MaxConcurrentHTTPRequests int `yaml:"max_concurrent_http_requests" json:"max_concurrent_http_requests"`
	MaxPerSessionConnections  int `yaml:"max_per_session_connections" json:"max_per_session_connections"`
	MaxHeaderBytes            int `yaml:"max_header_bytes" json:"max_header_bytes"`
	ReadHeaderTimeoutSeconds  int `yaml:"read_header_timeout_seconds" json:"read_header_timeout_seconds"`
	ReadTimeoutSeconds        int `yaml:"read_timeout_seconds" json:"read_timeout_seconds"`
	WriteTimeoutSeconds       int `yaml:"write_timeout_seconds" json:"write_timeout_seconds"`
	IdleTimeoutSeconds        int `yaml:"idle_timeout_seconds" json:"idle_timeout_seconds"`
	ShutdownTimeoutSeconds    int `yaml:"shutdown_timeout_seconds" json:"shutdown_timeout_seconds"`
	MaxQueuedWork             int `yaml:"max_queued_work" json:"max_queued_work"`
	MaxPendingEvidence        int `yaml:"max_pending_evidence" json:"max_pending_evidence"`
}
