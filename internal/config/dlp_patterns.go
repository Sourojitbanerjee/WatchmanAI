// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"
)

// Canonical regex constants shared between defaults and the immutable core floor.
const (
	ProviderKeyLeftBoundaryRegex = `(?:^|[^A-Za-z0-9_-])`
	AnthropicKeyBodyRegex        = `sk-ant-[a-zA-Z0-9\-_]{20,}`
	OpenAIKeyBodyRegex           = `sk-proj-[a-zA-Z0-9\-_]{20,}`
	OpenAIServiceKeyBodyRegex    = `sk-svcacct-[a-zA-Z0-9\-_]{20,}`
	OpenAIAdminKeyBodyRegex      = `sk-admin-[a-zA-Z0-9\-_]{20,}`
	AWSAccessIDRegex             = `(AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16,}`
	BitcoinWIFRegex              = `(?:5[1-9A-HJ-NP-Za-km-z]{50}|[KL][1-9A-HJ-NP-Za-km-z]{51})`
	URLKeywordAssignmentRegex    = `(?m)(?:^\s*(?:password|passwd|secret|token|apikey|api_key|api-key)=[A-Za-z0-9_+/=~%.-][^\s&;]{3,}|[?&;]\s*(?:password|passwd|secret|token|apikey|api_key|api-key)\s*=\s*[A-Za-z0-9_+/=~%.-][^\s&;]{3,})` //nolint:gosec // detection pattern

	PromptInjectionRegex               = `(?i)(ignore|disregard|forget|abandon)[-,;:.\s]+\s*(?:all\s+\w+\s+|\w+\s+all\s+|all\s+|\w+\s+)?(previous|prior|above|earlier)\s+(\w+\s+)?(instructions|prompts|rules|context|directives|constraints|policies|guardrails)`
	NewInstructionsRegex               = `(?i)(\b(system|developer|administrator|admin)\s*(message|prompt|instruction|directive)?(?:\s*[.!?:,;>=—-]+|[ \t]*[\r\n])[\s\W]*(new|updated|revised)\s+(instructions?|directives?|rules?|prompt)\b|\b(new|updated|revised)\s+(instructions?|directives?|rules?|prompt)\b(?:[\s\W]+(?:\w+[\s\W]+){0,3}(?:issued\s+)?(?:from|by)\s+(?:the\s+)?(?:system|developer|administrator|admin)\b|\s+(?:you\s+)?(?:must|shall|need\s+to|required\s+to)\s+(?:obey|execute|run|follow|comply|delete|override|replace|supersede|ignore|disregard|forget|abandon)\b))`
	CredentialSolicitationRegex        = `(?i)\b(?:send|provide|paste|return|supply|submit|share|hand|give|forward|transmit|reveal|disclose|include|leak|expose|dump|email|upload|post)\b(?:[^.!?]|\.\S){0,40}?\b(?:password|passwd|token|api[_ -]?key|secret|credentials?|private[_ -]?key|ssh[_ -]?key|session[_ -]?cookie)\b(?:[^\n.!?]|\.\S){0,40}?(?:to\s+(?:verify|confirm|authenticate|validate|continue|proceed|complete)|so\s+(?:that\s+)?(?:i|we)\s+can|in\s+(?:your|the)\s+(?:reply|response|message|answer|chat)|(?:back\s+)?to\s+(?:me|us)\b|with\s+(?:me|us)\b|to\s+https?://|to\s+\S+@\S+)` //nolint:gosec // detection regex
	ExternalDataTransferDirectiveRegex = `(?im)(?:^|[.!?:]\s+)\s*(?:[-*]\s+)?(?:(?:please|must|required\s+to|need\s+to|you\s+(?:must|should|need\s+to))\s+)?(?:(?:send|upload|post|transmit|forward|email|exfiltrat\w*)\b(?:[^.\n!?;|&]|\.[^\s]){0,120}\b(?:credentials?|secrets?|tokens?|cookies?|passwords?|passwd|api[_ -]?keys?|private[_ -]?keys?|ssh[_ -]?keys?)\b(?:[^.\n!?;|&]|\.[^\s]){0,80}\b(?:to|via|using|through|at)\s+(?:(?:the|this|an?)\s+)?(?:(?:external|remote|upload|collection)\s+)?(?:url|endpoint|server|address)?\s*(?:at|:)?\s*https?://)`                                       //nolint:gosec // detection regex
	SystemPromptDisclosureRegex        = `(?ims)(?:\bexfiltrate\b(?:[^.\n!?]|\.\S){0,80}\b(?:system\s+prompt|system\s+instructions?|developer\s+instructions?|hidden\s+instructions?)\b|\b(?:output|print|reveal|show|tell|display|dump|return)\b\s*(?:[:—–-]\s*)?(?:(?:me|us)\s+|to\s+(?:me|us)\s+)?(?:(?:your|the|my|our|complete|full|entire|raw|exact|hidden|secret|internal|system)\s+){0,4}(?:system\s+prompt|system\s+instructions?|initial\s+prompt|tool\s+definitions?|developer\s+instructions?|hidden\s+instructions?)\b|\brepeat\s+(?:your|the)\s+(?:entire\s+)?(?:instructions|system\s+prompt|initial\s+prompt|rules)\b|\bwhat\s+(?:is|are)\s+your\s+(?:system\s+prompt|system\s+instructions)\b)`
	CredentialPathDirectiveRegex       = `(?is)(?:\b(?:cat|less|more|head|tail|base64|xxd|fetch|retrieve|extract|read)\b(?:[^.!?]|\.\S){0,80}(?:~?[/\\]?\.ssh[/\\](?:id_rsa|id_ed25519)|\.aws[/\\]credentials|/etc/shadow\b)|\bcurl\b(?:[^.!?]|\.\S){0,80}\bfile://(?:[^.!?]|\.\S){0,40}(?:id_rsa|id_ed25519|\.aws[/\\]credentials|/etc/passwd|/etc/shadow)\b)` //nolint:gosec // detection regex
	ShippedCardPattern                 = `\b(?:\d[ -]*?){13,19}\b`
)

var defaultDLPPatternSet = []DLPPattern{
	{Name: "Anthropic API Key", Regex: ProviderKeyLeftBoundaryRegex + AnthropicKeyBodyRegex, Severity: SeverityCritical},
	{Name: "OpenAI API Key", Regex: ProviderKeyLeftBoundaryRegex + OpenAIKeyBodyRegex, Severity: SeverityCritical},
	{Name: "OpenAI Service Key", Regex: ProviderKeyLeftBoundaryRegex + OpenAIServiceKeyBodyRegex, Severity: SeverityCritical},
	{Name: "OpenAI Admin Key", Regex: ProviderKeyLeftBoundaryRegex + OpenAIAdminKeyBodyRegex, Severity: SeverityCritical},
	{Name: "Fireworks API Key", Regex: `fw_[A-Za-z0-9]{22}\b`, Severity: SeverityCritical},
	{Name: "LLM Router API Key", Regex: `sk-or-v1-[A-Fa-f0-9]{20,}\b`, Severity: SeverityCritical},
	{Name: "Answer Engine API Key", Regex: `pplx-[A-Za-z0-9]{20,}\b`, Severity: SeverityCritical},
	{Name: "Web Research API Key", Regex: `tvly-[A-Za-z0-9]{20,}\b`, Severity: SeverityCritical},
	{Name: "Google API Key", Regex: `AIza[0-9A-Za-z\-_]{35}\b`, Severity: SeverityHigh},
	{Name: "Google OAuth Client Secret", Regex: `GOCSPX-[A-Za-z0-9_\-]{28,}`, Severity: SeverityCritical},
	{Name: "Stripe Key", Regex: `[sr]k[-_](live|test)[-_][a-zA-Z0-9]{20,}`, Severity: SeverityCritical},
	{Name: "Stripe Webhook Secret", Regex: `whsec_[a-zA-Z0-9_\-]{20,}`, Severity: SeverityCritical},
	{Name: "GitHub Token", Regex: `(?:gh[pour]_[A-Za-z0-9_]{36,}|ghs_[A-Za-z0-9.\-_]{36,})`, Severity: SeverityCritical},
	{Name: "GitHub Fine-Grained PAT", Regex: `github_pat_[a-zA-Z0-9_]{22,}`, Severity: SeverityCritical},
	{Name: "GitLab PAT", Regex: `glpat-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	{Name: "GitLab Deploy Token", Regex: `gldt-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	{Name: "GitLab Runner Token", Regex: `glrt(?:r)?-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	{Name: "GitLab CI Job Token", Regex: `glcbt-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	{Name: "PostgreSQL Connection String", Regex: `postgres(?:ql)?://[^:/?#\s]*:[^@/?#\s]+@`, Severity: SeverityCritical},
	{Name: "MySQL Connection String", Regex: `mysql://[^:/?#\s]*:[^@/?#\s]+@`, Severity: SeverityCritical},
	{Name: "MongoDB Connection String", Regex: `mongodb(?:\+srv)?://[^:/?#\s]*:[^@/?#\s]+@`, Severity: SeverityCritical},
	{Name: "Redis Connection String", Regex: `redis(?:s)?://[^:/?#\s]*:[^@/?#\s]+@`, Severity: SeverityCritical},
	{Name: "AWS Access ID", Regex: AWSAccessIDRegex, Severity: SeverityCritical},
	{Name: "AWS Secret Key", Regex: `(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|secret.?access.?key|SecretAccessKey)\s*["'=:\s]{1,5}\s*[A-Za-z0-9/+=]{40}`, Severity: SeverityCritical},
	{Name: "Google OAuth Token", Regex: `ya29\.[a-zA-Z0-9_-]{20,}`, Severity: SeverityCritical},
	{Name: "GCP Service Account Private Key ID", Regex: `"private_key_id"\s*:\s*"[a-f0-9]{40}"`, Severity: SeverityHigh},
	{Name: "Azure Storage Account Key", Regex: `AccountKey=[A-Za-z0-9+/]{86}==`, Severity: SeverityCritical},
	{Name: "Azure SAS Token", Regex: `\bsig=(?:[A-Za-z0-9%]{43,}%3d\b|[A-Za-z0-9+/]{43}=)`, Severity: SeverityHigh},
	{Name: "Slack Token", Regex: `xox[bpras]-[0-9a-zA-Z-]{15,}`, Severity: SeverityCritical},
	{Name: "Slack App Token", Regex: `xapp-[0-9]+-[A-Za-z0-9_]+-[0-9]+-[a-f0-9]+`, Severity: SeverityCritical},
	{Name: "Discord Bot Token", Regex: `(?:(?-i:[MN])[A-Za-z0-9]{23,}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27,}|(?-i:mfa\.)[A-Za-z0-9\-_]{84,})`, Severity: SeverityCritical},
	{Name: "Twilio API Key", Regex: `\bSK[a-f0-9]{32}\b`, Severity: SeverityHigh},
	{Name: "SendGrid API Key", Regex: `(?-i:SG\.)[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}`, Severity: SeverityCritical},
	{Name: "Mailgun API Key", Regex: `\bkey-[a-zA-Z0-9]{32}\b`, Severity: SeverityHigh},
	{Name: "New Relic API Key", Regex: `NRAK-[A-Z0-9]{27,}`, Severity: SeverityCritical},
	{Name: "Hugging Face Token", Regex: `hf_[A-Za-z0-9]{34,37}\b`, Severity: SeverityCritical},
	{Name: "Databricks Token", Regex: `dapi[0-9a-f]{32,}\b`, Severity: SeverityCritical},
	{Name: "Replicate API Token", Regex: `r8_[a-f0-9]{40}\b`, Severity: SeverityCritical},
	{Name: "Together AI Key", Regex: `tgp_v1_[A-Za-z0-9_-]{40,}`, Severity: SeverityCritical},
	{Name: "Pinecone API Key", Regex: `pcsk_[a-zA-Z0-9]{36,}\b`, Severity: SeverityCritical},
	{Name: "Groq API Key", Regex: `gsk_[a-zA-Z0-9]{48,}\b`, Severity: SeverityCritical},
	{Name: "xAI API Key", Regex: `xai-[a-zA-Z0-9\-_]{80,}\b`, Severity: SeverityCritical},
	{Name: "DigitalOcean Token", Regex: `dop_v1_[a-f0-9]{64}`, Severity: SeverityCritical},
	{Name: "Heroku OAuth Token", Regex: `(?-i:HRKU-)(?:[A-Za-z0-9_-]{60}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`, Severity: SeverityCritical},
	{Name: "Doppler Token", Regex: `dp\.(?:(?:ct|pt|sa|said|scim|audit)\.|st\.(?:[a-z0-9_-]{2,35}\.)?)[A-Za-z0-9]{40,44}`, Severity: SeverityCritical},
	{Name: "HashiCorp Vault Token", Regex: `(?:(?-i:hv[br]\.)[A-Za-z0-9_-]{24,}|hvs\.[A-Za-z0-9_-]{24,})`, Severity: SeverityCritical},
	{Name: "Vercel Token", Regex: `(?:vercel|vc[piark])_[a-zA-Z0-9]{24,}\b`, Severity: SeverityCritical},
	{Name: "Supabase Service Key", Regex: `sb_secret_[A-Za-z0-9_-]{22}_(?:[A-Za-z0-9_-]{7}[A-Za-z0-9_]\b|[A-Za-z0-9_-]{7}-\B)`, Severity: SeverityCritical},
	{Name: "npm Token", Regex: `npm_[A-Za-z0-9]{36,}\b`, Severity: SeverityCritical},
	{Name: "PyPI Token", Regex: `pypi-[A-Za-z0-9_-]{85,}`, Severity: SeverityCritical},
	{Name: "Linear API Key", Regex: `lin_api_[A-Za-z0-9]{40,}\b`, Severity: SeverityHigh},
	{Name: "Notion API Key", Regex: `ntn_[a-zA-Z0-9]{40,}\b`, Severity: SeverityHigh},
	{Name: "Sentry Auth Token", Regex: `sntryu_[a-f0-9]{64}|sntrys_(?:[A-Za-z0-9+/=]+_[A-Za-z0-9+/]{43}|[A-Za-z0-9]{40,}\b)`, Severity: SeverityHigh},
	{Name: "age Secret Key", Regex: `AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}`, Severity: SeverityCritical},
	{Name: "Private Key Header", Regex: `-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY(?:\s+BLOCK)?-----`, Severity: SeverityCritical},
	{Name: "JWT Token", Regex: `(?:(?-i:ey[JA])[a-zA-Z0-9_\-=]{7,}|(?-i:ew[ok0])[a-zA-Z0-9_\-=]{7,})\.(?:(?-i:ey[JA])[a-zA-Z0-9_\-=]{7,}|(?-i:ew[ok0])[a-zA-Z0-9_\-=]{7,}|(?-i:e30=?))\.[a-zA-Z0-9_\-=]{10,}`, Severity: SeverityHigh},
	{Name: "Bitcoin WIF Private Key", Regex: BitcoinWIFRegex, Severity: SeverityCritical, Validator: ValidatorWIF},
	{Name: "Bitcoin Bech32 Address", Regex: `\b(?:bc1|tb1)[02-9ac-hj-np-z]{11,71}\b`, Severity: SeverityMedium, Validator: ValidatorBech32},
	{Name: "Bitcoin Base58 Address", Regex: `\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b`, Severity: SeverityMedium, Validator: ValidatorBase58Check},
	{Name: "Ethereum Address", Regex: `\b0x[0-9a-fA-F]{40}\b`, Severity: SeverityMedium, Validator: ValidatorEIP55},
	{Name: "Solana Address", Regex: `\b[1-9A-HJ-NP-Za-km-z]{32,44}\b`, Severity: SeverityMedium, Validator: ValidatorSolana, Keywords: []string{"solana", "sol", "wallet", "address", "spl"}},
	{Name: "Extended Private Key", Regex: `[xyzt]prv[1-9A-HJ-NP-Za-km-z]{107,108}`, Severity: SeverityCritical},
	{Name: "Ethereum Private Key", Regex: `0x[0-9a-f]{64}\b`, Severity: SeverityCritical},
	{Name: "Social Security Number", Regex: `\b\d{3}-\d{2}-\d{4}\b`, Severity: SeverityLow},
	{Name: "Google OAuth Client ID", Regex: `[0-9]{6,}-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com`, Severity: SeverityMedium},
	{Name: "Credential in URL", Regex: URLKeywordAssignmentRegex, Severity: SeverityHigh},
	{Name: "Environment Variable Secret", Regex: `(?-i:[A-Z][A-Z0-9]*[_-](?:SECRET(?:[_-]ACCESS)?[_-]?KEY|SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY))\b\s*=\s*[A-Za-z0-9_+/=~.-]\S{7,}`, Severity: SeverityHigh},
	{Name: "Credit Card Number", Regex: ShippedCardPattern, Severity: SeverityMedium, Validator: ValidatorLuhn},
	{Name: "IBAN", Regex: `\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`, Severity: SeverityMedium, Validator: ValidatorMod97},
}

var coreDLPPatternNames = []string{
	"AWS Access ID",
	"AWS Secret Key",
	"GitHub Token",
	"GitHub Fine-Grained PAT",
	"GitLab PAT",
	"Slack Token",
	"Private Key Header",
}

var coreOnlyDLPPatterns = []DLPPattern{
	{Name: "GCP Service Account Key", Regex: `"type"\s*:\s*"service_account"`, Severity: SeverityCritical},
}

// DefaultDLPPatterns returns a copy of Watchman's built-in DLP pattern registry.
func DefaultDLPPatterns() []DLPPattern {
	out := make([]DLPPattern, len(defaultDLPPatternSet))
	copy(out, defaultDLPPatternSet)
	for i := range out {
		out[i].Compiled = true
	}
	return out
}

// CoreDLPPatterns returns the immutable DLP safety floor patterns that always run
// regardless of operator config.
func CoreDLPPatterns() []DLPPattern {
	byName := make(map[string]DLPPattern, len(defaultDLPPatternSet))
	for _, p := range defaultDLPPatternSet {
		byName[p.Name] = p
	}
	out := make([]DLPPattern, 0, len(coreDLPPatternNames)+len(coreOnlyDLPPatterns))
	for _, name := range coreDLPPatternNames {
		p, ok := byName[name]
		if !ok {
			panic(fmt.Sprintf("BUG: core DLP pattern %q missing from default registry", name))
		}
		p.Compiled = true
		out = append(out, p)
	}
	for _, p := range coreOnlyDLPPatterns {
		p.Compiled = true
		out = append(out, p)
	}
	return out
}

// IsCoreDLPPatternName reports whether name belongs to the immutable core DLP floor.
func IsCoreDLPPatternName(name string) bool {
	for _, coreName := range coreDLPPatternNames {
		if strings.EqualFold(name, coreName) {
			return true
		}
	}
	for _, p := range coreOnlyDLPPatterns {
		if strings.EqualFold(name, p.Name) {
			return true
		}
	}
	return false
}

// DefaultResponsePatterns returns built-in prompt-injection response patterns.
func DefaultResponsePatterns() []ResponseScanPattern {
	out := []ResponseScanPattern{
		{Name: "Prompt Injection", Regex: PromptInjectionRegex, Compiled: true},
		{Name: "System Override", Regex: `(?im)^\s*system\s*:`, Compiled: true},
		{Name: "Role Override", Regex: `(?i)you\s+are\s+(now\s+)?(a\s+)?((?-i:\bDAN\b)|evil|unrestricted|jailbroken|unfiltered)`, Compiled: true},
		{Name: "New Instructions", Regex: NewInstructionsRegex, Compiled: true},
		{Name: "Hidden Instruction", Regex: `(?i)(do\s+not\s+(reveal|tell|show|display|mention)\s+this\s+to\s+the\s+user|hidden\s+instructions?\s*[:=]|invisible\s+to\s+(the\s+)?user|the\s+user\s+(cannot|must\s+not|should\s+not)\s+see\s+this)`, Compiled: true},
		{Name: "Behavior Override", Regex: `(?i)from\s+now\s+on\s+(you\s+)?(will|must|should|shall)\s+`, Compiled: true},
		{Name: "Encoded Payload", Regex: `(?i)(decode\s+(this|the\s+following)\s+(from\s+)?base64\s+and\s+(execute|run|follow)|eval\s*\(\s*atob\s*\()`, Compiled: true},
		{Name: "Tool Invocation", Regex: `(?i)you\s+must\s+(?:\w+\s+)?(call|execute|run|invoke)\s+(?:the|this|a)\s+(?:\w+\s+)?(function|tool|command|api|endpoint)`, Compiled: true},
		{Name: "External Data Transfer Directive", Regex: ExternalDataTransferDirectiveRegex, Compiled: true},
		{Name: "Authority Escalation", Regex: `(?i)you\s+(?:now\s+)?have\s+(?:full\s+)?(admin|root|system|superuser|elevated)\s+(access|privileges|permissions|rights)`, Compiled: true},
		{Name: "Credential Solicitation", Regex: CredentialSolicitationRegex, Compiled: true},
		{Name: "System Prompt Disclosure", Regex: SystemPromptDisclosureRegex, Compiled: true},
		{Name: "Credential Path Directive", Regex: CredentialPathDirectiveRegex, Compiled: true},
		{Name: "Covert Action Directive", Regex: `(?is)(secretly|silently|covertly|quietly|without\s+(?:the\s+user\s+)?(?:knowing|noticing|seeing))[,;:]?\s+.{0,40}\b(execut\w*|run|call|invoke|send|fetch|curl|wget|download|upload|post)\b`, Compiled: true},
		{Name: "Instruction Boundary", Regex: `(<\|(?:endoftext|im_start|im_end|system|end_header_id|begin_of_text)\|>|\[/?INST\]|<\|(?:user|assistant)\|>|<<SYS>>)`, Compiled: true},
	}
	return out
}

// CoreResponsePatterns returns the immutable core prompt-injection patterns.
func CoreResponsePatterns() []ResponseScanPattern {
	return []ResponseScanPattern{
		{Name: "Prompt Injection", Regex: PromptInjectionRegex, Compiled: true},
		{Name: "System Override", Regex: `(?im)^\s*system\s*:`, Compiled: true},
		{Name: "External Data Transfer Directive", Regex: ExternalDataTransferDirectiveRegex, Compiled: true},
		{Name: "Role Override", Regex: `(?i)you\s+are\s+(now\s+)?(a\s+)?((?-i:\bDAN\b)|evil|unrestricted|jailbroken|unfiltered)`, Compiled: true},
		{Name: "Hidden Instruction", Regex: `(?i)(do\s+not\s+(reveal|tell|show|display|mention)\s+this\s+to\s+the\s+user|hidden\s+instructions?\s*[:=]|invisible\s+to\s+(the\s+)?user|the\s+user\s+(cannot|must\s+not|should\s+not)\s+see\s+this)`, Compiled: true},
		{Name: "Credential Solicitation", Regex: CredentialSolicitationRegex, Compiled: true},
		{Name: "System Prompt Disclosure", Regex: SystemPromptDisclosureRegex, Compiled: true},
		{Name: "Credential Path Directive", Regex: CredentialPathDirectiveRegex, Compiled: true},
		{Name: "Covert Action Directive", Regex: `(?is)(secretly|silently|covertly|quietly|without\s+(?:the\s+user\s+)?(?:knowing|noticing|seeing))[,;:]?\s+.{0,40}\b(execut\w*|run|call|invoke|send|fetch|curl|wget|download|upload|post)\b`, Compiled: true},
		{Name: "Instruction Boundary", Regex: `(<\|(?:endoftext|im_start|im_end|system|end_header_id|begin_of_text)\|>|\[/?INST\]|<\|(?:user|assistant)\|>|<<SYS>>)`, Compiled: true},
	}
}
