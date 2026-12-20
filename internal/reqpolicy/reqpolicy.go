// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package reqpolicy implements Watchman's declarative HTTP route, method-override,
// GraphQL operation, and JSON discriminator policy matcher.
package reqpolicy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/destination"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
)

var methodOverrideHeaders = []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"}

// EffectiveMethod resolves standard HTTP method override headers to prevent POST tunneling bypasses.
func EffectiveMethod(baseMethod string, headers http.Header) (method string, ambiguous bool) {
	base := strings.ToUpper(strings.TrimSpace(baseMethod))
	var chosen string
	for name, vals := range headers {
		isOverride := false
		for _, h := range methodOverrideHeaders {
			if strings.EqualFold(name, h) {
				isOverride = true
				break
			}
		}
		if !isOverride {
			continue
		}
		for _, v := range vals {
			m := strings.ToUpper(strings.TrimSpace(v))
			if m == "" {
				continue
			}
			if chosen != "" && chosen != m {
				return "", true
			}
			chosen = m
		}
	}
	if chosen != "" {
		return chosen, false
	}
	return base, false
}

// NormalizePath decodes bounded percent-encoding layers and resolves dot segments.
func NormalizePath(rawPath string) string {
	p := rawPath
	for range 5 {
		unesc, err := url.PathUnescape(p)
		if err != nil || unesc == p {
			break
		}
		p = unesc
	}
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// GraphQLOp represents an extracted GraphQL root operation and selected root fields.
type GraphQLOp struct {
	Type   string // "query" | "mutation" | "subscription"
	Fields []string
}

var gqlRootRe = regexp.MustCompile(`(?is)^\s*(?:(query|mutation|subscription)\b[^{]*\{|\{)\s*([A-Za-z0-9_]+)`)

// ExtractGraphQL parses GraphQL JSON body or query string up to valid JSON checks.
func ExtractGraphQL(raw []byte) (GraphQLOp, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return GraphQLOp{}, false
	}
	var doc struct {
		Query string `json:"query"`
	}
	if json.Unmarshal(trimmed, &doc) != nil || strings.TrimSpace(doc.Query) == "" {
		return GraphQLOp{}, false
	}
	m := gqlRootRe.FindStringSubmatch(doc.Query)
	if m == nil {
		return GraphQLOp{}, false
	}
	opType := strings.ToLower(m[1])
	if opType == "" {
		opType = "query"
	}
	return GraphQLOp{Type: opType, Fields: []string{m[2]}}, true
}

// compiledRule pairs config.RequestPolicyRule with compiled matchers.
type compiledRule struct {
	raw        config.RequestPolicyRule
	methods    map[string]struct{}
	pathRe     *regexp.Regexp
	gqlFieldRe *regexp.Regexp
	discVals   map[string]struct{}
}

// Matcher evaluates HTTP requests deterministically against configured rules.
type Matcher struct {
	enabled bool
	cfg     *config.RequestPolicy
	rules   []compiledRule
}

// NewMatcher builds a compiled Matcher from optional config.RequestPolicy.
func NewMatcher(cfg *config.RequestPolicy) (*Matcher, error) {
	if cfg == nil || !cfg.Enabled {
		return &Matcher{}, nil
	}
	for _, mode := range []struct {
		name string
		val  string
	}{
		{"on_parse_error", cfg.OnParseError},
		{"on_opaque_operation", cfg.OnOpaqueOperation},
		{"on_undecodable_encoding", cfg.OnUndecodableEncoding},
	} {
		if mode.val != "" && mode.val != config.ActionBlock && mode.val != config.ActionWarn && mode.val != config.ActionAllow {
			return nil, fmt.Errorf("request_policy.%s %q is invalid", mode.name, mode.val)
		}
	}
	out := &Matcher{enabled: true, cfg: cfg}
	for i, r := range cfg.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return nil, fmt.Errorf("request_policy.rules[%d].name must not be empty", i)
		}
		switch r.Action {
		case config.ActionAllow, config.ActionWarn, config.ActionBlock:
		default:
			return nil, fmt.Errorf("request_policy.rules[%d].action %q is invalid", i, r.Action)
		}
		cr := compiledRule{raw: r}
		if len(r.Route.Methods) > 0 {
			cr.methods = make(map[string]struct{}, len(r.Route.Methods))
			for _, m := range r.Route.Methods {
				cr.methods[strings.ToUpper(strings.TrimSpace(m))] = struct{}{}
			}
		}
		if r.Route.PathPattern != "" {
			re, err := regexp.Compile(r.Route.PathPattern)
			if err != nil {
				return nil, fmt.Errorf("request_policy.rules[%d].route.path_pattern: %w", i, err)
			}
			cr.pathRe = re
		}
		if r.GraphQLFieldPattern != "" {
			re, err := regexp.Compile(r.GraphQLFieldPattern)
			if err != nil {
				return nil, fmt.Errorf("request_policy.rules[%d].graphql_field_pattern: %w", i, err)
			}
			cr.gqlFieldRe = re
		}
		if len(r.DiscriminatorValues) > 0 {
			cr.discVals = make(map[string]struct{}, len(r.DiscriminatorValues))
			for _, v := range r.DiscriminatorValues {
				cr.discVals[v] = struct{}{}
			}
		}
		out.rules = append(out.rules, cr)
	}
	return out, nil
}

// Evaluate checks host, method, path, headers, and optional JSON/GraphQL body against rules.
func (m *Matcher) Evaluate(host, baseMethod, rawPath string, headers http.Header, body []byte, transport string) decision.Decision {
	if m == nil || !m.enabled {
		return decision.Allow(transport, "request_policy")
	}
	method, ambiguous := EffectiveMethod(baseMethod, headers)
	if ambiguous {
		return decision.Block(transport, "request_policy", blockreason.RequestPolicy, "conflicting HTTP method override headers")
	}
	normHost := destination.NormalizeHost(host)
	normPath := NormalizePath(rawPath)
	ct := ""
	if headers != nil {
		ct = strings.ToLower(strings.TrimSpace(strings.Split(headers.Get("Content-Type"), ";")[0]))
	}

	var parsedJSON map[string]any
	jsonChecked := false
	jsonValid := true
	parseBody := func() {
		if jsonChecked || len(bytes.TrimSpace(body)) == 0 {
			return
		}
		jsonChecked = true
		if err := jsonscan.ValidateKeys(body, jsonscan.MaxNestingDepth); err != nil {
			jsonValid = false
			return
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		_ = dec.Decode(&parsedJSON)
	}

	for _, cr := range m.rules {
		if len(cr.raw.Route.Hosts) > 0 && !destination.MatchesDomainList(normHost, cr.raw.Route.Hosts) {
			continue
		}
		if len(cr.methods) > 0 {
			if _, ok := cr.methods[method]; !ok {
				continue
			}
		}
		if cr.raw.Route.PathPrefix != "" && !strings.HasPrefix(normPath, cr.raw.Route.PathPrefix) {
			continue
		}
		if cr.pathRe != nil && !cr.pathRe.MatchString(normPath) {
			continue
		}
		if cr.raw.Route.ContentType != "" && !strings.EqualFold(ct, cr.raw.Route.ContentType) {
			continue
		}
		if cr.raw.GraphQLOperation != "" || cr.gqlFieldRe != nil {
			parseBody()
			if !jsonValid {
				return m.onParseError(transport)
			}
			op, ok := ExtractGraphQL(body)
			if !ok {
				continue
			}
			if cr.raw.GraphQLOperation != "" && !strings.EqualFold(op.Type, cr.raw.GraphQLOperation) {
				continue
			}
			if cr.gqlFieldRe != nil {
				fieldMatched := false
				for _, f := range op.Fields {
					if cr.gqlFieldRe.MatchString(f) {
						fieldMatched = true
						break
					}
				}
				if !fieldMatched {
					continue
				}
			}
		}
		if cr.raw.DiscriminatorField != "" {
			parseBody()
			if !jsonValid {
				return m.onParseError(transport)
			}
			if parsedJSON == nil {
				continue
			}
			val, exists := parsedJSON[cr.raw.DiscriminatorField]
			if !exists {
				continue
			}
			sVal := fmt.Sprint(val)
			if len(cr.discVals) > 0 {
				if _, ok := cr.discVals[sVal]; !ok {
					continue
				}
			}
		}

		reason := cr.raw.Reason
		if reason == "" {
			reason = fmt.Sprintf("request matched policy rule %q", cr.raw.Name)
		}
		f := finding.Finding{
			ID:       finding.DeterministicID("request_policy", cr.raw.Name, normHost, normPath),
			Scanner:  "request_policy",
			RuleID:   cr.raw.Name,
			Category: finding.CategoryContext,
			Severity: config.SeverityHigh,
			Action:   cr.raw.Action,
			Location: normHost + normPath,
			Reason:   reason,
		}
		if cr.raw.Shadow || cr.raw.Action == config.ActionWarn {
			return decision.Warn(transport, "request_policy", blockreason.RequestPolicy, reason, f)
		}
		if cr.raw.Action == config.ActionAllow {
			return decision.Allow(transport, "request_policy")
		}
		// Unknown actions fail closed.
		return decision.Block(transport, "request_policy", blockreason.RequestPolicy, reason, f)
	}

	return decision.Allow(transport, "request_policy")
}

func (m *Matcher) onParseError(transport string) decision.Decision {
	if m.cfg != nil && m.cfg.OnParseError == config.ActionWarn {
		return decision.Warn(transport, "request_policy", blockreason.BadRequest, "request_policy could not parse JSON/GraphQL body")
	}
	if m.cfg != nil && m.cfg.OnParseError == config.ActionAllow {
		return decision.Allow(transport, "request_policy")
	}
	return decision.Block(transport, "request_policy", blockreason.BadRequest, "request_policy failed closed on unparseable/ambiguous JSON body")
}
