// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import "strings"

// RemediationGuidance provides operator-facing policy context and agent-safe
// explanations (excluding internal policy knobs that agents must not game).
type RemediationGuidance struct {
	AgentReason  string `json:"agent_reason"`
	OperatorHint string `json:"operator_hint"`
	PolicyKnob   string `json:"policy_knob,omitempty"`
}

// GuidanceForResult maps a scanner block label and reason to remediation guidance.
func GuidanceForResult(scannerName, reason string) RemediationGuidance {
	switch scannerName {
	case ScannerSSRFMetadata:
		return RemediationGuidance{
			AgentReason:  "blocked attempt to access a cloud instance metadata endpoint",
			OperatorHint: "Cloud metadata addresses (169.254.169.254, 168.63.129.16, 100.100.100.200, fd00:ec2::254) are immutable SSRF targets and cannot be allowlisted.",
		}
	case ScannerSSRF:
		if strings.Contains(reason, "DNS resolution failed") || strings.Contains(reason, "blocked name") {
			return RemediationGuidance{
				AgentReason:  "destination hostname could not be safely resolved",
				OperatorHint: "Verify upstream DNS reachability or inspect dns.host_overrides and ssrf.fail_closed.",
				PolicyKnob:   "ssrf.fail_closed",
			}
		}
		return RemediationGuidance{
			AgentReason:  "destination resolved to a private or internal network range",
			OperatorHint: "To allow an intentional internal host, add the hostname to trusted_domains or its non-metadata CIDR to ssrf.ip_allowlist. Inspect full details with 'watchman explain <url>'.",
			PolicyKnob:   "trusted_domains / ssrf.ip_allowlist",
		}
	case ScannerDLP:
		return RemediationGuidance{
			AgentReason:  "blocked potential secret or credential disclosure",
			OperatorHint: "Remove the credential from the URL or inspect dlp.patterns (immutable core DLP patterns remain active).",
			PolicyKnob:   "dlp.patterns",
		}
	case ScannerAllowlist:
		return RemediationGuidance{
			AgentReason:  "destination host is not in the configured allowlist",
			OperatorHint: "Add the destination domain to api_allowlist if authorized.",
			PolicyKnob:   "api_allowlist",
		}
	case ScannerBlocklist:
		return RemediationGuidance{
			AgentReason:  "destination domain is blocked by policy",
			OperatorHint: "Remove the domain from fetch_proxy.monitoring.blocklist only if explicitly safe.",
			PolicyKnob:   "fetch_proxy.monitoring.blocklist",
		}
	case ScannerEntropy:
		return RemediationGuidance{
			AgentReason:  "blocked URL query or path with suspiciously high entropy",
			OperatorHint: "Adjust fetch_proxy.monitoring.entropy_threshold or add a scoped query/path exclusion.",
			PolicyKnob:   "fetch_proxy.monitoring.entropy_threshold",
		}
	case ScannerSubdomainEntropy:
		return RemediationGuidance{
			AgentReason:  "blocked hostname with suspiciously high subdomain entropy",
			OperatorHint: "Adjust fetch_proxy.monitoring.subdomain_entropy_threshold or subdomain_entropy_exclusions.",
			PolicyKnob:   "fetch_proxy.monitoring.subdomain_entropy_threshold",
		}
	case ScannerCRLF:
		return RemediationGuidance{
			AgentReason:  "blocked URL containing CRLF header-injection bytes",
			OperatorHint: "URLs containing CR/LF or encoded %0d/%0a sequences are unconditionally rejected.",
		}
	case ScannerPathTraversal:
		return RemediationGuidance{
			AgentReason:  "blocked URL containing path traversal sequences",
			OperatorHint: "Canonicalize paths before sending URLs to Watchman.",
		}
	case ScannerRateLimit:
		return RemediationGuidance{
			AgentReason:  "per-domain request rate limit exceeded",
			OperatorHint: "Increase fetch_proxy.monitoring.max_requests_per_minute if the request rate is expected.",
			PolicyKnob:   "fetch_proxy.monitoring.max_requests_per_minute",
		}
	case ScannerDataBudget:
		return RemediationGuidance{
			AgentReason:  "per-domain data transfer budget exceeded",
			OperatorHint: "Increase fetch_proxy.monitoring.max_data_per_minute if transfer volume is legitimate.",
			PolicyKnob:   "fetch_proxy.monitoring.max_data_per_minute",
		}
	case ScannerScheme:
		return RemediationGuidance{
			AgentReason:  "blocked unsupported URL scheme",
			OperatorHint: "Only http and https URLs (or ws/wss on WebSocket proxy paths) are allowed.",
		}
	case ScannerLength:
		return RemediationGuidance{
			AgentReason:  "blocked URL exceeding max_url_length",
			OperatorHint: "Increase fetch_proxy.monitoring.max_url_length if long URLs are required.",
			PolicyKnob:   "fetch_proxy.monitoring.max_url_length",
		}
	case ScannerContext:
		return RemediationGuidance{
			AgentReason:  "scan stopped because request context expired or was cancelled",
			OperatorHint: "Retry with a valid non-cancelled context.",
		}
	default:
		return RemediationGuidance{
			AgentReason:  "blocked by Watchman security scanner",
			OperatorHint: "Run 'watchman explain <url>' with your watchman.yaml config for stage-by-stage details.",
		}
	}
}

// HintForBlock returns an operator remediation hint string for r.
func HintForBlock(r *Result) string {
	if r == nil || r.Allowed {
		return ""
	}
	return GuidanceForResult(r.Scanner, r.Reason).OperatorHint
}
