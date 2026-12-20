// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/network"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

// Scanner label constants identifying individual stages of the URL pipeline.
const (
	ScannerParser           = "parser"
	ScannerScheme           = "scheme"
	ScannerLength           = "length"
	ScannerSSRF             = "ssrf"
	ScannerSSRFMetadata     = "ssrf_metadata"
	ScannerAllowlist        = "allowlist"
	ScannerBlocklist        = "blocklist"
	ScannerRateLimit        = "ratelimit"
	ScannerDLP              = "dlp"
	ScannerEntropy          = "entropy"
	ScannerSubdomainEntropy = "subdomain_entropy"
	ScannerDataBudget       = "databudget"
	ScannerPathTraversal    = "path_traversal"
	ScannerCRLF             = "crlf_injection"
	ScannerContext          = "context"
	ScannerAll              = "all"
)

// ResultClass distinguishes genuine threat blocks from protective limits,
// configuration mismatches, resolver outages, and structural exemptions.
type ResultClass int

const (
	ClassThreat ResultClass = iota
	ClassProtective
	ClassConfigMismatch
	ClassInfrastructureError
	ClassStructuralExemption
	ClassHeuristicEntropy
)

// DNSErrorKind classifies resolver failure modes.
type DNSErrorKind string

const (
	DNSErrorNone     DNSErrorKind = ""
	DNSErrorTimeout  DNSErrorKind = "timeout"
	DNSErrorNXDOMAIN DNSErrorKind = "nxdomain"
	DNSErrorLookup   DNSErrorKind = "lookup_error"
	DNSErrorSinkhole DNSErrorKind = "sinkhole_unspecified"
)

const defaultNestedURLResolveBudget = 5 * time.Second

// WarnMatch holds non-blocking informational matches discovered during URL scanning.
type WarnMatch struct {
	PatternName string `json:"pattern_name"`
	Severity    string `json:"severity"`
}

// CheckStage records a stage name, status, and reason for `watchman explain`.
type CheckStage struct {
	Stage  string `json:"stage"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// Result is the deterministic outcome of scanning a URL.
type Result struct {
	Allowed         bool         `json:"allowed"`
	Reason          string       `json:"reason,omitempty"`
	Scanner         string       `json:"scanner"`
	Score           float64      `json:"score"`
	Class           ResultClass  `json:"class"`
	DNSErrorKind    DNSErrorKind `json:"dns_error_kind,omitempty"`
	SSRFResolvedIPs []string     `json:"ssrf_resolved_ips,omitempty"`
	Hint            string       `json:"hint,omitempty"`
	WarnMatches     []WarnMatch  `json:"warn_matches,omitempty"`
	Stages          []CheckStage `json:"stages,omitempty"`
}

// Findings converts a blocked or warning Result into redacted Findings.
func (r Result) Findings(targetURL string) []finding.Finding {
	out := make([]finding.Finding, 0, len(r.WarnMatches)+1)
	if !r.Allowed {
		cat := categoryForScanner(r.Scanner)
		out = append(out, finding.Finding{
			ID:         finding.DeterministicID("url", r.Scanner, targetURL, r.Reason),
			Scanner:    r.Scanner,
			RuleID:     r.Scanner,
			Category:   cat,
			Severity:   severityForScanner(r.Scanner),
			Action:     config.ActionBlock,
			Location:   finding.RedactValue(targetURL),
			Reason:     r.Reason,
			PolicyKnob: GuidanceForResult(r.Scanner, r.Reason).PolicyKnob,
			Immutable:  r.Scanner == ScannerSSRFMetadata || r.Scanner == ScannerCRLF || r.Scanner == ScannerScheme,
		})
	}
	for _, wm := range r.WarnMatches {
		out = append(out, finding.Finding{
			ID:       finding.DeterministicID("url_warn", wm.PatternName, targetURL),
			Scanner:  ScannerDLP,
			RuleID:   wm.PatternName,
			Category: finding.CategoryDLP,
			Severity: wm.Severity,
			Action:   config.ActionWarn,
			Location: finding.RedactValue(targetURL),
			Reason:   wm.PatternName + " detected (warn)",
		})
	}
	return out
}

func categoryForScanner(scannerName string) finding.Category {
	switch scannerName {
	case ScannerSSRFMetadata:
		return finding.CategorySSRFMetadata
	case ScannerSSRF:
		return finding.CategorySSRF
	case ScannerDLP:
		return finding.CategoryDLP
	case ScannerEntropy, ScannerSubdomainEntropy:
		return finding.CategoryEntropy
	case ScannerAllowlist:
		return finding.CategoryAllowlist
	case ScannerBlocklist:
		return finding.CategoryBlocklist
	case ScannerScheme:
		return finding.CategoryScheme
	case ScannerCRLF:
		return finding.CategoryCRLF
	case ScannerPathTraversal:
		return finding.CategoryTraversal
	case ScannerRateLimit:
		return finding.CategoryRateLimit
	case ScannerDataBudget:
		return finding.CategoryDataBudget
	case ScannerContext:
		return finding.CategoryContext
	default:
		return finding.CategoryParser
	}
}

func severityForScanner(scannerName string) string {
	switch scannerName {
	case ScannerSSRFMetadata, ScannerSSRF, ScannerDLP, ScannerCRLF:
		return config.SeverityCritical
	case ScannerScheme, ScannerBlocklist, ScannerAllowlist, ScannerPathTraversal:
		return config.SeverityHigh
	case ScannerEntropy, ScannerSubdomainEntropy, ScannerRateLimit, ScannerDataBudget:
		return config.SeverityMedium
	default:
		return config.SeverityHigh
	}
}

type scanOptions struct {
	recordRate      bool
	websocket       bool
	reservation     *RateReservation
	mintReservation bool
}

// Scan validates rawURL through Watchman's deterministic 16-stage URL pipeline
// and atomically consumes a rate-limit slot when allowed.
func (s *Scanner) Scan(ctx context.Context, rawURL string) Result {
	res, _ := s.scanWithOptions(ctx, rawURL, scanOptions{recordRate: true})
	return res
}

// ScanConnect scans an HTTPS CONNECT target and mints a single-use RateReservation
// for one subsequent inner request when allowed.
func (s *Scanner) ScanConnect(ctx context.Context, rawURL string) (Result, *RateReservation) {
	return s.scanWithOptions(ctx, rawURL, scanOptions{recordRate: true, mintReservation: true})
}

// ScanWithReservation scans rawURL while optionally consuming reservation from ScanConnect.
func (s *Scanner) ScanWithReservation(ctx context.Context, rawURL string, reservation *RateReservation) Result {
	res, _ := s.scanWithOptions(ctx, rawURL, scanOptions{recordRate: true, reservation: reservation})
	return res
}

// ScanWebSocket scans a ws:// or wss:// WebSocket URL through the full pipeline.
func (s *Scanner) ScanWebSocket(ctx context.Context, rawURL string) Result {
	res, _ := s.scanWithOptions(ctx, rawURL, scanOptions{recordRate: true, websocket: true})
	return res
}

// ScanPreflight scans rawURL (including current rate capacity) without debiting a slot.
func (s *Scanner) ScanPreflight(ctx context.Context, rawURL string) Result {
	res, _ := s.scanWithOptions(ctx, rawURL, scanOptions{})
	return res
}

// ScanURLCoreFloor evaluates only immutable core URL safety rules (length cap,
// CRLF, scheme, literal metadata/non-overridable SSRF, and core DLP), even if
// permissive settings or config overrides exist.
func ScanURLCoreFloor(rawURL string) Result {
	sc := MustNew(nil)
	defer sc.Close()
	if len(rawURL) > config.DefaultMaxURLLength {
		return Result{Allowed: false, Reason: fmt.Sprintf("URL length %d exceeds maximum %d", len(rawURL), config.DefaultMaxURLLength), Scanner: ScannerLength, Score: 0.8}
	}
	if r := checkCRLF(rawURL); !r.Allowed {
		return r
	}
	parsed, err := url.Parse(normalize.URLInput(rawURL))
	if err != nil {
		return Result{Allowed: false, Reason: fmt.Sprintf("invalid URL: %v", err), Scanner: ScannerParser, Score: 1.0}
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return Result{Allowed: false, Reason: "scheme not allowed: only http and https", Scanner: ScannerScheme, Score: 1.0}
	}
	hostname := strings.ToLower(parsed.Hostname())
	dest, ok := urlDestination(parsed, hostname)
	if !ok {
		return Result{Allowed: false, Reason: "invalid destination host or port", Scanner: ScannerParser, Score: 1.0}
	}
	if r := sc.checkCoreSSRFLiteral(dest); !r.Allowed {
		return r
	}
	scanURL := parsed
	if sig := detectValidSigV4(parsed); sig.Valid {
		scanURL = scrubSigV4Credential(parsed, sig.KeyID)
	}
	if dlpRes := sc.scanURLDLP(context.Background(), rawURL, scanURL, true); !dlpRes.Clean {
		return Result{Allowed: false, Reason: formatURLDLPReason(dlpRes.Matches), Scanner: ScannerDLP, Score: 1.0}
	}
	return Result{Allowed: true, Scanner: ScannerAll}
}

// RecordTransferBytes records bytes read for domain against the DataBudget.
func (s *Scanner) RecordTransferBytes(domain string, n int) {
	if s != nil && s.dataBudget != nil && domain != "" && n > 0 {
		s.dataBudget.Record(destination.NormalizeHost(domain), n)
	}
}

func (s *Scanner) scanWithOptions(ctx context.Context, rawURL string, opts scanOptions) (Result, *RateReservation) {
	if ctx == nil || ctx.Err() != nil {
		r := Result{
			Allowed: false,
			Reason:  "request context unavailable",
			Scanner: ScannerContext,
			Score:   1.0,
		}
		r.Hint = HintForBlock(&r)
		return r, nil
	}
	if s == nil {
		return Result{Allowed: false, Reason: "scanner not initialized", Scanner: ScannerParser, Score: 1.0}, nil
	}
	var minted *RateReservation
	r := s.runURLPipeline(ctx, rawURL, opts, &minted)
	if !r.Allowed {
		if r.Hint == "" {
			r.Hint = HintForBlock(&r)
		}
		minted = nil
	}
	return r, minted
}

func (s *Scanner) runURLPipeline(ctx context.Context, rawURL string, opts scanOptions, minted **RateReservation) Result {
	var stages []CheckStage
	record := func(stage, status, reason string) {
		stages = append(stages, CheckStage{Stage: stage, Status: status, Reason: reason})
	}
	failWith := func(r Result, stage string) Result {
		record(stage, "blocked", r.Reason)
		r.Stages = stages
		return r
	}

	// Stage 1: Length limit before normalization/rewriting.
	if s.maxURLLength > 0 && len(rawURL) > s.maxURLLength {
		return failWith(Result{
			Allowed: false,
			Reason:  fmt.Sprintf("URL length %d exceeds maximum %d", len(rawURL), s.maxURLLength),
			Scanner: ScannerLength,
			Score:   0.8,
		}, "length")
	}
	record("length", "pass", "")

	// Stage 2: CRLF header-injection detection before whitespace trimming.
	if r := checkCRLF(rawURL); !r.Allowed {
		return failWith(r, "crlf")
	}
	record("crlf", "pass", "")

	// Stage 3: Syntactic parse & scheme/destination canonicalization.
	cleanedInput := normalize.URLInput(rawURL)
	parsed, err := url.Parse(cleanedInput)
	if err != nil {
		return failWith(Result{
			Allowed: false,
			Reason:  fmt.Sprintf("invalid URL: %v", err),
			Scanner: ScannerParser,
			Score:   1.0,
		}, "parser")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if opts.websocket {
		if scheme != "ws" && scheme != "wss" {
			return failWith(Result{Allowed: false, Reason: "scheme not allowed: only ws and wss", Scanner: ScannerScheme, Score: 1.0}, "scheme")
		}
	} else {
		if scheme != "http" && scheme != "https" {
			return failWith(Result{Allowed: false, Reason: "scheme not allowed: only http and https", Scanner: ScannerScheme, Score: 1.0}, "scheme")
		}
	}
	record("scheme", "pass", "")

	hostname := parsed.Hostname()
	dest, destOK := urlDestination(parsed, hostname)
	if !destOK {
		return failWith(Result{Allowed: false, Reason: "invalid destination host or port", Scanner: ScannerParser, Score: 1.0}, "parser")
	}
	normHost := dest.Host
	record("parser", "pass", normHost)

	// Stage 4: Path traversal defense-in-depth.
	if r := checkPathTraversal(parsed); !r.Allowed {
		return failWith(r, "path_traversal")
	}
	record("path_traversal", "pass", "")

	// Stage 5: Allowlist (strict mode only).
	if r := s.checkAllowlist(dest); !r.Allowed {
		return failWith(r, "allowlist")
	}
	record("allowlist", "pass", "")

	// Stage 6: Blocklist (before DNS lookup).
	if r := s.checkBlocklist(normHost); !r.Allowed {
		return failWith(r, "blocklist")
	}
	record("blocklist", "pass", "")

	// Stage 7: Core SSRF literal floor (handles hex, octal, int, short inet_aton, embedded IPv6).
	if r := s.checkCoreSSRFLiteral(dest); !r.Allowed {
		return failWith(r, "ssrf_literal")
	}
	record("ssrf_literal", "pass", "")

	// Stage 8: SigV4 AWS presigned carve-out.
	sigV4 := detectValidSigV4(parsed)
	scanURL := parsed
	if sigV4.Valid {
		scanURL = scrubSigV4Credential(parsed, sigV4.KeyID)
	}

	// Stage 9: Immutable Core DLP on URL BEFORE DNS resolution.
	coreDLPRes := s.scanURLDLP(ctx, rawURL, scanURL, true)
	if !coreDLPRes.Clean {
		return failWith(Result{
			Allowed: false,
			Reason:  formatURLDLPReason(coreDLPRes.Matches),
			Scanner: ScannerDLP,
			Score:   1.0,
		}, "core_dlp")
	}
	record("core_dlp", "pass", "")

	// Stage 10: Configurable DLP + seed phrases + canaries + env/file leaks on URL.
	var warnMatches []WarnMatch
	fullDLPRes := s.scanURLDLP(ctx, rawURL, scanURL, false)
	for _, wm := range fullDLPRes.Informational {
		warnMatches = append(warnMatches, WarnMatch{PatternName: wm.PatternName, Severity: wm.Severity})
	}
	if !fullDLPRes.Clean {
		res := failWith(Result{
			Allowed:     false,
			Reason:      formatURLDLPReason(fullDLPRes.Matches),
			Scanner:     ScannerDLP,
			Score:       1.0,
			WarnMatches: warnMatches,
		}, "dlp")
		return res
	}
	if sigV4.Valid && sigV4.Expires > sigV4LongExpiryThreshold {
		warnMatches = append(warnMatches, WarnMatch{
			PatternName: WarnPatternSigV4LongExpiry,
			Severity:    config.SeverityInfo,
		})
	}
	record("dlp", "pass", "")

	// Stage 11: URL path/query entropy checks.
	if r := s.checkURLEntropy(scanURL, normHost); !r.Allowed {
		r.WarnMatches = warnMatches
		return failWith(r, "entropy")
	}
	record("entropy", "pass", "")

	// Stage 12: Subdomain entropy check (before DNS resolution).
	if r := s.checkSubdomainEntropy(normHost); !r.Allowed {
		r.WarnMatches = warnMatches
		return failWith(r, "subdomain_entropy")
	}
	record("subdomain_entropy", "pass", "")

	// Stage 13: Nested URL destinations in query parameters (before outer DNS lookup).
	if r := s.checkNestedURLs(ctx, parsed); !r.Allowed {
		r.WarnMatches = warnMatches
		return failWith(r, "nested_urls")
	}
	record("nested_urls", "pass", "")

	// Stage 14: DNS-resolved SSRF defense + snapshot capture.
	ssrfRes := s.checkSSRF(ctx, dest)
	if !ssrfRes.Allowed {
		ssrfRes.WarnMatches = warnMatches
		return failWith(ssrfRes, "ssrf_dns")
	}
	record("ssrf_dns", "pass", strings.Join(ssrfRes.SSRFResolvedIPs, ","))

	// Stage 15: Per-domain sliding-window rate limit & data budget.
	if r := s.checkRateLimit(normHost, opts, minted); !r.Allowed {
		r.WarnMatches = warnMatches
		return failWith(r, "ratelimit")
	}
	record("ratelimit", "pass", "")

	if r := s.checkDataBudget(normHost); !r.Allowed {
		r.WarnMatches = warnMatches
		return failWith(r, "databudget")
	}
	record("databudget", "pass", "")

	// Stage 16: Final context expiry/cancellation check.
	if ctx.Err() != nil {
		return failWith(Result{
			Allowed:     false,
			Reason:      "request context cancelled",
			Scanner:     ScannerContext,
			Score:       1.0,
			WarnMatches: warnMatches,
		}, "context")
	}

	class := ClassThreat
	if sigV4.Valid {
		class = ClassStructuralExemption
	}
	return Result{
		Allowed:         true,
		Scanner:         ScannerAll,
		Score:           0.0,
		Class:           class,
		SSRFResolvedIPs: ssrfRes.SSRFResolvedIPs,
		WarnMatches:     warnMatches,
		Stages:          stages,
	}
}

func urlDestination(parsed *url.URL, rawHost string) (destination.Destination, bool) {
	if parsed == nil || rawHost == "" {
		return destination.Destination{}, false
	}
	portNum := uint16(0)
	if portStr := parsed.Port(); portStr != "" {
		p, err := destination.ParsePort(portStr)
		if err != nil {
			return destination.Destination{}, false
		}
		portNum = p
	} else {
		switch strings.ToLower(parsed.Scheme) {
		case "https", "wss":
			portNum = 443
		case "http", "ws":
			portNum = 80
		default:
			return destination.Destination{}, false
		}
	}
	d, err := destination.New(destination.NetworkTCP, rawHost, portNum)
	if err != nil {
		return destination.Destination{}, false
	}
	return d, true
}

func checkCRLF(rawURL string) Result {
	if idx := strings.IndexByte(rawURL, '#'); idx != -1 {
		rawURL = rawURL[:idx]
	}
	lower := strings.ToLower(rawURL)
	switch {
	case strings.Contains(lower, "%0d%0a"):
		return Result{Allowed: false, Reason: "CRLF injection sequence in URL", Scanner: ScannerCRLF, Score: 0.9}
	case strings.Contains(lower, "%250d%250a"):
		return Result{Allowed: false, Reason: "double-encoded CRLF injection sequence in URL", Scanner: ScannerCRLF, Score: 0.9}
	case strings.Contains(lower, "%0a") || strings.Contains(lower, "%0d"):
		return Result{Allowed: false, Reason: "encoded CR or LF in URL", Scanner: ScannerCRLF, Score: 0.9}
	case strings.Contains(lower, "%250a") || strings.Contains(lower, "%250d"):
		return Result{Allowed: false, Reason: "double-encoded CR or LF in URL", Scanner: ScannerCRLF, Score: 0.9}
	case strings.ContainsAny(rawURL, "\r\n"):
		return Result{Allowed: false, Reason: "raw CRLF bytes in URL", Scanner: ScannerCRLF, Score: 0.9}
	default:
		return Result{Allowed: true}
	}
}

func checkPathTraversal(parsed *url.URL) Result {
	rawPath := parsed.RawPath
	if rawPath == "" {
		rawPath = parsed.Path
	}
	lowerPath := strings.ToLower(rawPath)
	dotdots := []string{"..", "%2e.", ".%2e", "%2e%2e"}
	seps := []string{"/", "\\", "%2f", "%5c"}
	for _, dd := range dotdots {
		for _, left := range seps {
			for _, right := range seps {
				if strings.Contains(lowerPath, left+dd+right) {
					return Result{Allowed: false, Reason: "path traversal sequence in URL", Scanner: ScannerPathTraversal, Score: 0.7}
				}
			}
			if strings.HasSuffix(lowerPath, left+dd) {
				return Result{Allowed: false, Reason: "path traversal sequence in URL", Scanner: ScannerPathTraversal, Score: 0.7}
			}
		}
	}
	if strings.Contains(lowerPath, "/%252e%252e/") ||
		strings.Contains(lowerPath, "/%252e%252e%252f") ||
		strings.HasSuffix(lowerPath, "/%252e%252e") {
		return Result{Allowed: false, Reason: "double-encoded path traversal in URL", Scanner: ScannerPathTraversal, Score: 0.7}
	}
	return Result{Allowed: true}
}

func (s *Scanner) checkAllowlist(dest destination.Destination) Result {
	if len(s.allowlist) == 0 {
		return Result{Allowed: true}
	}
	if destination.MatchesDomainList(dest.Host, s.allowlist) {
		return Result{Allowed: true}
	}
	return Result{
		Allowed: false,
		Reason:  fmt.Sprintf("domain not in allowlist: %s", dest.Host),
		Scanner: ScannerAllowlist,
		Score:   1.0,
	}
}

func (s *Scanner) checkBlocklist(hostname string) Result {
	for _, pat := range s.blocklist {
		if destination.MatchDomain(hostname, pat) {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("domain blocked: %s matches %s", hostname, pat),
				Scanner: ScannerBlocklist,
				Score:   1.0,
			}
		}
	}
	return Result{Allowed: true}
}

func (s *Scanner) checkCoreSSRFLiteral(dest destination.Destination) Result {
	ip, isLiteral := dest.IP()
	if !isLiteral {
		return Result{Allowed: true}
	}
	if destination.IsNonOverridableSSRFTarget(ip) {
		if destination.IsCloudMetadataIP(ip) && s.blockMetadata {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("SSRF blocked: cloud metadata literal %s", dest.Host),
				Scanner: ScannerSSRFMetadata,
				Score:   1.0,
			}
		}
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("SSRF blocked: non-overridable internal literal %s", dest.Host),
			Scanner: ScannerSSRF,
			Score:   1.0,
		}
	}
	if s.allowPrivateIPs {
		return Result{Allowed: true}
	}
	if s.IsIPAllowlisted(ip) {
		return Result{Allowed: true}
	}
	if s.IsInternalIP(ip) {
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("SSRF blocked: internal IP literal %s", dest.Host),
			Scanner: ScannerSSRF,
			Score:   1.0,
		}
	}
	return Result{Allowed: true}
}

func (s *Scanner) checkSSRF(ctx context.Context, dest destination.Destination) Result {
	hostname := dest.Host
	if ip, ok := dest.IP(); ok {
		// Re-run floor/internal check so AllowPrivateIPs=false/true invariants hold uniformly.
		if res := s.checkCoreSSRFLiteral(dest); !res.Allowed {
			return res
		}
		return Result{Allowed: true, SSRFResolvedIPs: []string{ip.String()}}
	}

	lookupCtx, cancel := context.WithTimeout(ctx, s.dnsTimeout)
	defer cancel()
	ips, err := s.resolver.LookupHost(lookupCtx, hostname)
	if err != nil || len(ips) == 0 {
		if !s.ssrfFailClosed {
			return Result{Allowed: true}
		}
		kind, reason := classifyDNSError(hostname, err)
		return Result{
			Allowed:      false,
			Reason:       reason,
			Scanner:      ScannerSSRF,
			Score:        1.0,
			Class:        ClassInfrastructureError,
			DNSErrorKind: kind,
		}
	}

	if s.dnsMaxIPs > 0 && len(ips) > s.dnsMaxIPs {
		if !s.ssrfFailClosed {
			ips = ips[:s.dnsMaxIPs]
		} else {
			return Result{
				Allowed:      false,
				Reason:       fmt.Sprintf("DNS resolution for %s returned %d addresses, above the limit of %d", hostname, len(ips), s.dnsMaxIPs),
				Scanner:      ScannerSSRF,
				Score:        1.0,
				Class:        ClassInfrastructureError,
				DNSErrorKind: DNSErrorLookup,
			}
		}
	}

	malformed := 0
	for _, raw := range ips {
		literal := raw
		if idx := strings.Index(literal, "%"); idx != -1 {
			literal = literal[:idx]
		}
		if net.ParseIP(literal) == nil {
			malformed++
		}
	}
	if malformed > 0 && s.ssrfFailClosed {
		return Result{
			Allowed:      false,
			Reason:       fmt.Sprintf("DNS resolution for %s returned a malformed address", hostname),
			Scanner:      ScannerSSRF,
			Score:        1.0,
			Class:        ClassInfrastructureError,
			DNSErrorKind: DNSErrorLookup,
		}
	}

	parsed := destination.ParseResolved(ips)
	if len(parsed) == 0 && s.ssrfFailClosed {
		return Result{
			Allowed:      false,
			Reason:       fmt.Sprintf("DNS resolution failed for %s: no valid IP addresses returned", hostname),
			Scanner:      ScannerSSRF,
			Score:        1.0,
			Class:        ClassInfrastructureError,
			DNSErrorKind: DNSErrorLookup,
		}
	}

	// Floor check ALWAYS runs BEFORE IsTrustedDomain and BEFORE AllowPrivateIPs.
	if hit, found := destination.FirstFloorHit(parsed); found {
		if destination.AllUnspecified(parsed) {
			return Result{
				Allowed:      false,
				Reason:       fmt.Sprintf("DNS for %s answered %s, the address DNS filters use for a blocked name", hostname, hit.Display),
				Scanner:      ScannerSSRF,
				Score:        1.0,
				Class:        ClassInfrastructureError,
				DNSErrorKind: DNSErrorSinkhole,
			}
		}
		if destination.IsCloudMetadataIP(hit.IP) && s.blockMetadata {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("SSRF blocked: %s resolves to cloud metadata endpoint %s", hostname, hit.Display),
				Scanner: ScannerSSRFMetadata,
				Score:   1.0,
			}
		}
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("SSRF blocked: %s resolves to non-overridable internal IP %s", hostname, hit.Display),
			Scanner: ScannerSSRF,
			Score:   1.0,
		}
	}

	resolvedStrings := make([]string, 0, len(parsed))
	for _, p := range parsed {
		resolvedStrings = append(resolvedStrings, p.IP.String())
	}

	if s.allowPrivateIPs || s.IsTrustedDomain(hostname) {
		return Result{Allowed: true, SSRFResolvedIPs: resolvedStrings}
	}

	if hit, found := destination.FirstInternalHit(parsed, s.internalCIDRs, s.IsIPAllowlisted); found {
		res := Result{
			Allowed: false,
			Reason:  fmt.Sprintf("SSRF blocked: %s resolves to internal IP %s", hostname, hit.Display),
			Scanner: ScannerSSRF,
			Score:   1.0,
		}
		if s.IsInAPIAllowlist(hostname) {
			res.Class = ClassConfigMismatch
			res.Hint = HintForScanner(ScannerSSRF)
		}
		return res
	}
	// Apply the authoritative special-purpose address classification to every
	// resolved answer as well. This keeps hostname resolution consistent with
	// literal-IP checks for IPv4 and IPv6 special-purpose ranges that are not
	// listed in the operator's internal CIDR set.
	for _, p := range parsed {
		if p.IP == nil || s.IsIPAllowlisted(p.IP) || !network.IsInternalIP(p.IP) {
			continue
		}
		res := Result{
			Allowed: false,
			Reason:  fmt.Sprintf("SSRF blocked: %s resolves to internal IP %s", hostname, p.Display),
			Scanner: ScannerSSRF,
			Score:   1.0,
		}
		if s.IsInAPIAllowlist(hostname) {
			res.Class = ClassConfigMismatch
			res.Hint = HintForScanner(ScannerSSRF)
		}
		return res
	}

	return Result{Allowed: true, SSRFResolvedIPs: resolvedStrings}
}

func classifyDNSError(hostname string, err error) (DNSErrorKind, string) {
	if err == nil {
		return DNSErrorLookup, fmt.Sprintf("DNS resolution failed for %s: empty response", hostname)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return DNSErrorTimeout, fmt.Sprintf("DNS resolution failed for %s: timeout", hostname)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return DNSErrorTimeout, fmt.Sprintf("DNS resolution failed for %s: timeout", hostname)
		}
		if dnsErr.IsNotFound {
			return DNSErrorNXDOMAIN, fmt.Sprintf("DNS resolution failed for %s: NXDOMAIN", hostname)
		}
	}
	return DNSErrorLookup, fmt.Sprintf("DNS resolution failed for %s: %v", hostname, err)
}

func HintForScanner(scannerName string) string {
	return GuidanceForResult(scannerName, "").OperatorHint
}

func (s *Scanner) scanURLDLP(ctx context.Context, rawURL string, parsed *url.URL, coreOnly bool) TextDLPResult {
	var views []string
	views = append(views, parsed.String())
	if rawURL != "" && rawURL != parsed.String() {
		views = append(views, rawURL)
	}
	if parsed.User != nil {
		views = append(views, parsed.User.String())
	}
	if parsed.Hostname() != "" {
		views = append(views, parsed.Hostname())
	}
	if parsed.Path != "" {
		views = append(views, parsed.Path)
	}
	if parsed.RawQuery != "" {
		views = append(views, parsed.RawQuery)
		// Ordered concatenation catches secrets split across query values (?a=sk-&b=ant-...).
		var b strings.Builder
		for _, pair := range strings.Split(parsed.RawQuery, "&") {
			_, val, _ := strings.Cut(pair, "=")
			if val != "" {
				b.WriteString(IterativeDecode(val))
			}
		}
		if b.Len() > 0 {
			views = append(views, b.String())
		}
	}
	if parsed.Fragment != "" {
		views = append(views, parsed.Fragment)
	}

	host := destination.NormalizeHost(parsed.Hostname())
	memo := newDecodingMemo(false)
	var matches []TextDLPMatch

	for _, v := range views {
		if coreOnly {
			matches = append(matches, s.scanPatternSetText(ctx, v, memo, textDLPOptions{host: host}, true)...)
		} else {
			matches = append(matches, s.scanCanaryText(v, memo)...)
			if s.dlpEnabled {
				matches = append(matches, s.scanPatternSetText(ctx, v, memo, textDLPOptions{host: host}, false)...)
			}
			matches = append(matches, s.scanKnownAndSeedsText(v, memo.normalize(v), memo)...)
		}
	}
	return buildTextDLPResult(matches, memo.inspectionIncomplete)
}

func formatURLDLPReason(matches []TextDLPMatch) string {
	if len(matches) == 0 {
		return "DLP policy blocked URL content"
	}
	return fmt.Sprintf("DLP match: %s (%s)", matches[0].PatternName, matches[0].Severity)
}

func (s *Scanner) checkURLEntropy(parsed *url.URL, hostname string) Result {
	if s.entropyThreshold <= 0 {
		return Result{Allowed: true}
	}
	if parsed.RawQuery != "" && !destination.MatchesDomainList(hostname, s.queryExclusions) {
		for idx, pair := range strings.Split(parsed.RawQuery, "&") {
			k, v, hasEq := strings.Cut(pair, "=")
			dk := IterativeDecode(k)
			if len(dk) >= s.entropyMinLen {
				if e := ShannonEntropy(dk); e > s.entropyThreshold {
					return Result{
						Allowed: false,
						Reason:  fmt.Sprintf("high entropy query key at position %d (%.2f > %.2f threshold)", idx+1, e, s.entropyThreshold),
						Scanner: ScannerEntropy,
						Score:   0.85,
						Class:   ClassHeuristicEntropy,
					}
				}
			}
			if hasEq {
				dv := IterativeDecode(v)
				if len(dv) >= s.entropyMinLen {
					if e := ShannonEntropy(dv); e > s.entropyThreshold {
						return Result{
							Allowed: false,
							Reason:  fmt.Sprintf("high entropy query param at position %d (%.2f > %.2f threshold)", idx+1, e, s.entropyThreshold),
							Scanner: ScannerEntropy,
							Score:   0.85,
							Class:   ClassHeuristicEntropy,
						}
					}
				}
			}
		}
	}

	if parsed.Path != "" && !s.isPathEntropyExcluded(hostname, parsed.Path) {
		for _, seg := range strings.Split(parsed.Path, "/") {
			if len(seg) < s.entropyMinLen {
				continue
			}
			decoded := iterativePercentDecode(seg)
			if len(decoded) >= s.entropyMinLen {
				if e := ShannonEntropy(decoded); e > s.entropyThreshold {
					return Result{
						Allowed: false,
						Reason:  fmt.Sprintf("high entropy URL path segment (%.2f > %.2f threshold)", e, s.entropyThreshold),
						Scanner: ScannerEntropy,
						Score:   0.8,
						Class:   ClassHeuristicEntropy,
					}
				}
			}
		}
	}
	return Result{Allowed: true}
}

func (s *Scanner) isPathEntropyExcluded(hostname, path string) bool {
	for _, ex := range s.pathEntropyExclusions {
		if destination.MatchDomain(hostname, ex.Host) && strings.HasPrefix(path, ex.PathPrefix) {
			return true
		}
	}
	return false
}

func (s *Scanner) checkSubdomainEntropy(hostname string) Result {
	if s.subdomainEntropyThreshold <= 0 {
		return Result{Allowed: true}
	}
	e := CalculateSubdomainEntropy(hostname, s.subdomainExclusions)
	if e > s.subdomainEntropyThreshold {
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("high subdomain entropy (%.2f > %.2f threshold)", e, s.subdomainEntropyThreshold),
			Scanner: ScannerSubdomainEntropy,
			Score:   0.85,
			Class:   ClassHeuristicEntropy,
		}
	}
	return Result{Allowed: true}
}

type nestedURLCandidate struct {
	position int
	text     string
}

func (s *Scanner) checkNestedURLs(ctx context.Context, parsed *url.URL) Result {
	if !s.scanNestedURLs || parsed == nil || parsed.RawQuery == "" {
		return Result{Allowed: true}
	}
	memo := newDecodingMemo(false)
	var candidates []nestedURLCandidate
	addCand := func(pos int, text string) {
		t := strings.TrimSpace(text)
		if t == "" || (s.maxURLLength > 0 && len(t) > s.maxURLLength) {
			return
		}
		if strings.HasPrefix(t, "//") {
			t = "https:" + t
		}
		candidates = append(candidates, nestedURLCandidate{position: pos, text: t})
	}

	for idx, pair := range strings.Split(parsed.RawQuery, "&") {
		pos := idx + 1
		k, v, _ := strings.Cut(pair, "=")
		for _, raw := range []string{k, v} {
			if raw == "" {
				continue
			}
			addCand(pos, raw)
			if pct := iterativePercentDecode(raw); pct != raw {
				addCand(pos, pct)
			}
			for _, d := range memo.decode(raw, true) {
				addCand(pos, d.text)
			}
		}
	}
	if memo.inspectionIncomplete {
		return Result{
			Allowed: false,
			Reason:  "nested URL decoding exceeded inspection bounds",
			Scanner: ScannerParser,
			Score:   1.0,
		}
	}
	if len(candidates) == 0 {
		return Result{Allowed: true}
	}

	const maxNestedURLTargets = 16
	nestedCtx, cancel := context.WithTimeout(ctx, s.nestedURLResolveBudget)
	defer cancel()
	seen := make(map[string]struct{}, min(len(candidates), maxNestedURLTargets))

	for _, c := range candidates {
		np, err := url.Parse(c.text)
		if err != nil {
			continue
		}
		sc := strings.ToLower(np.Scheme)
		if sc != "http" && sc != "https" {
			continue
		}
		ndest, ok := urlDestination(np, np.Hostname())
		if !ok {
			continue
		}
		key := fmt.Sprintf("%s:%d", ndest.Host, ndest.Port)
		if _, dup := seen[key]; dup {
			continue
		}
		if len(seen) >= maxNestedURLTargets {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("nested URL destinations exceeded per-URL target limit (%d)", maxNestedURLTargets),
				Scanner: ScannerParser,
				Score:   1.0,
			}
		}
		seen[key] = struct{}{}

		for _, chk := range []Result{
			s.checkAllowlist(ndest),
			s.checkBlocklist(ndest.Host),
			s.checkCoreSSRFLiteral(ndest),
			s.checkSSRF(nestedCtx, ndest),
		} {
			if !chk.Allowed {
				chk.Reason = fmt.Sprintf("nested URL in query parameter at position %d: %s", c.position, chk.Reason)
				if nestedCtx.Err() != nil && ctx.Err() == nil && chk.DNSErrorKind == DNSErrorTimeout {
					chk.Reason = fmt.Sprintf("nested URL destinations exceeded shared resolution budget (%s)", s.nestedURLResolveBudget)
				}
				return chk
			}
		}
	}
	return Result{Allowed: true}
}

func (s *Scanner) checkRateLimit(domain string, opts scanOptions, minted **RateReservation) Result {
	if s.rateLimiter == nil {
		return Result{Allowed: true}
	}
	if !opts.recordRate {
		if !s.rateLimiter.IsAllowed(domain) {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("rate limit exceeded for domain %s (%d req/min)", domain, s.rateLimiter.maxPerMinute),
				Scanner: ScannerRateLimit,
				Score:   0.6,
				Class:   ClassProtective,
			}
		}
		return Result{Allowed: true}
	}
	ok, res := s.rateLimiter.checkAndRecord(domain, opts.reservation, opts.mintReservation)
	if !ok {
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("rate limit exceeded for domain %s (%d req/min)", domain, s.rateLimiter.maxPerMinute),
			Scanner: ScannerRateLimit,
			Score:   0.6,
			Class:   ClassProtective,
		}
	}
	if res != nil && minted != nil {
		*minted = res
	}
	return Result{Allowed: true}
}

func (s *Scanner) checkDataBudget(domain string) Result {
	if s.dataBudget == nil {
		return Result{Allowed: true}
	}
	if !s.dataBudget.IsAllowed(domain) {
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("data budget exceeded for domain %s (%d bytes/min)", domain, s.dataBudget.maxBytesPerMin),
			Scanner: ScannerDataBudget,
			Score:   0.7,
			Class:   ClassProtective,
		}
	}
	return Result{Allowed: true}
}

// ParseIPLiteral exposes destination.ParseIPLiteral on package scanner for callers.
func ParseIPLiteral(host string) net.IP {
	return destination.ParseIPLiteral(host)
}

// MatchDomain exposes destination.MatchDomain for callers across Watchman.
func MatchDomain(hostname, pattern string) bool {
	return destination.MatchDomain(hostname, pattern)
}

// FormatPort renders uint16 port cleanly.
func FormatPort(p uint16) string {
	return strconv.FormatUint(uint64(p), 10)
}
