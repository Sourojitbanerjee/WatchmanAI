// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package policy implements deterministic MCP tool-call policy evaluation with
// shell obfuscation normalization, JSON argument key/type/value matching, and
// extensible allow/warn/block/approval verdicts.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/jsonrpc"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

var (
	shellIFSRe        = regexp.MustCompile(`\$\{!?IFS(?:[^a-zA-Z0-9_}][^}]*)?\}|\$IFS\b`)
	shellOctalRe      = regexp.MustCompile(`\\([0-7]{1,3})`)
	shellHexRe        = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	shellEscapeRe     = regexp.MustCompile(`\\(\w)`)
	shellPositionalRe = regexp.MustCompile(`\$\{[@*]\}|\$[@*]`)
	shellHomeSlashRe  = regexp.MustCompile(`\$\{(?:HOME|PWD|OLDPWD)(?::0:1|::1)\}`)
	simpleCmdSubRe    = regexp.MustCompile(`\$\(\s*(?:echo|printf)\s+(?:['"]?%\S*['"]?\s+)*['"]?(\w+)['"]?\s*\)`)
	backtickCmdSubRe  = regexp.MustCompile("`\\s*(?:echo|printf)\\s+(?:['\"]?%\\S*['\"]?\\s+)*['\"]?(\\w+)['\"]?\\s*`")
	braceExpansionRe  = regexp.MustCompile(`\{([\w./:~@=*?+-]*(?:,[\w./:~@=*?+-]*)+)\}`)
	quoteStripper     = strings.NewReplacer("$'", "", `$"`, "", "'", "", `"`, "", "`", "")
)

var policyPreNormalize = strings.NewReplacer(
	"\u0443", "u", "\u0423", "U",
	"\u0432", "b", "\u0412", "B",
	"\u043d", "n", "\u041d", "N",
)

// CompiledRule holds precompiled regex matchers for one ToolPolicyRule.
type CompiledRule struct {
	Raw        config.ToolPolicyRule
	ToolRe     *regexp.Regexp
	ArgRe      *regexp.Regexp
	ArgKeyRe   *regexp.Regexp
	ArgValueIn map[string]struct{}
}

// Config holds compiled MCP tool policy rules and default fallback action.
type Config struct {
	Enabled       bool
	DefaultAction string
	Rules         []*CompiledRule
}

// New compiles a config.MCPToolPolicy into an execution-ready policy Config.
func New(cfg config.MCPToolPolicy) (*Config, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if !validPolicyAction(cfg.DefaultAction, config.ActionAllow, config.ActionBlock, config.ActionAsk, config.ActionWarn) {
		return nil, fmt.Errorf("mcp_tool_policy.default_action %q is invalid", cfg.DefaultAction)
	}
	out := &Config{
		Enabled:       true,
		DefaultAction: cfg.DefaultAction,
		Rules:         make([]*CompiledRule, 0, len(cfg.Rules)),
	}
	for i, r := range cfg.Rules {
		if strings.TrimSpace(r.Tool) == "" {
			return nil, fmt.Errorf("mcp_tool_policy.rules[%d].tool must not be empty", i)
		}
		if !validPolicyAction(r.Action, config.ActionAllow, config.ActionBlock, config.ActionAsk, config.ActionWarn, config.ActionDefer, config.ActionStepUp) {
			return nil, fmt.Errorf("mcp_tool_policy.rules[%d].action %q is invalid", i, r.Action)
		}
		toolRe, err := regexp.Compile(r.Tool)
		if err != nil {
			return nil, fmt.Errorf("mcp_tool_policy.rules[%d].tool: %w", i, err)
		}
		var argRe, argKeyRe *regexp.Regexp
		if r.ArgPattern != "" {
			argRe, err = regexp.Compile(r.ArgPattern)
			if err != nil {
				return nil, fmt.Errorf("mcp_tool_policy.rules[%d].arg_pattern: %w", i, err)
			}
		}
		if r.ArgKey != "" {
			argKeyRe, err = regexp.Compile(r.ArgKey)
			if err != nil {
				return nil, fmt.Errorf("mcp_tool_policy.rules[%d].arg_key: %w", i, err)
			}
		}
		var valueSet map[string]struct{}
		if len(r.ArgValueIn) > 0 {
			valueSet = make(map[string]struct{}, len(r.ArgValueIn))
			for _, v := range r.ArgValueIn {
				valueSet[v] = struct{}{}
			}
		}
		out.Rules = append(out.Rules, &CompiledRule{
			Raw:        r,
			ToolRe:     toolRe,
			ArgRe:      argRe,
			ArgKeyRe:   argKeyRe,
			ArgValueIn: valueSet,
		})
	}
	return out, nil
}

// Verdict represents a deterministic MCP tool policy decision.
type Verdict struct {
	Matched  bool
	Action   string
	Rule     string
	Reason   string
	Tool     string
	Field    string
	Evidence string
}

// Evaluate checks toolName + rawArgs deterministically against compiled rules.
// Rules do not invent hardcoded name blocks; only configured rules + DefaultAction govern outcome.
func (c *Config) Evaluate(toolName string, rawArgs json.RawMessage) Verdict {
	if c == nil || !c.Enabled {
		return Verdict{Action: config.ActionAllow, Tool: toolName}
	}
	if len(bytes.TrimSpace(rawArgs)) > 0 && string(bytes.TrimSpace(rawArgs)) != jsonrpc.Null {
		if err := jsonscan.ValidateKeys(rawArgs, jsonscan.MaxNestingDepth); err != nil {
			return Verdict{
				Matched: true,
				Action:  config.ActionBlock,
				Rule:    "invalid_tool_arguments",
				Reason:  "tool call arguments failed strict JSON key/depth validation: " + err.Error(),
				Tool:    toolName,
			}
		}
	}

	nameCandidates := []string{toolName}
	if alias, ok := normalize.MCPToolNameAlias(toolName); ok && alias != toolName {
		nameCandidates = append(nameCandidates, alias)
	}

	leaves, err := extractLeaves(rawArgs)
	if err != nil {
		return Verdict{
			Matched: true,
			Action:  config.ActionBlock,
			Rule:    "malformed_tool_arguments",
			Reason:  "malformed tool argument JSON",
			Tool:    toolName,
		}
	}

	for _, rule := range c.Rules {
		toolMatches := false
		for _, cand := range nameCandidates {
			if rule.ToolRe.MatchString(cand) {
				toolMatches = true
				break
			}
		}
		if !toolMatches {
			continue
		}

		// Tool-name-only rule.
		if rule.ArgRe == nil && rule.ArgKeyRe == nil && rule.Raw.ArgType == "" && len(rule.ArgValueIn) == 0 {
			reason := rule.Raw.Reason
			if reason == "" {
				reason = fmt.Sprintf("tool %q matched policy rule", toolName)
			}
			return Verdict{
				Matched: true,
				Action:  rule.Raw.Action,
				Rule:    rule.Raw.Tool,
				Reason:  reason,
				Tool:    toolName,
			}
		}

		if leaf, ok := matchRuleArgs(rule, leaves); ok {
			reason := rule.Raw.Reason
			if reason == "" {
				reason = fmt.Sprintf("tool %q argument matched policy rule", toolName)
			}
			return Verdict{
				Matched:  true,
				Action:   rule.Raw.Action,
				Rule:     rule.Raw.Tool,
				Reason:   reason,
				Tool:     toolName,
				Field:    leaf.key,
				Evidence: redact.SanitizeLogString(truncateEvidence(leaf.raw)),
			}
		}
	}

	// No explicit rule matched -> deterministic default action. An unset or
	// unknown default fails closed instead of silently allowing the call.
	defAction := c.DefaultAction
	if !validPolicyAction(defAction, config.ActionAllow, config.ActionBlock, config.ActionAsk, config.ActionWarn) {
		defAction = config.ActionBlock
	}
	return Verdict{
		Matched: defAction != config.ActionAllow,
		Action:  defAction,
		Rule:    "mcp_tool_policy.default_action",
		Reason:  fmt.Sprintf("default tool policy (%s) applied for %q", defAction, toolName),
		Tool:    toolName,
	}
}

type argLeaf struct {
	key      string
	valType  string
	raw      string
	variants []string
}

func matchRuleArgs(rule *CompiledRule, leaves []argLeaf) (argLeaf, bool) {
	for _, leaf := range leaves {
		if rule.ArgKeyRe != nil && !rule.ArgKeyRe.MatchString(leaf.key) {
			continue
		}
		if rule.Raw.ArgType != "" && leaf.valType != rule.Raw.ArgType {
			continue
		}
		if len(rule.ArgValueIn) > 0 {
			if _, ok := rule.ArgValueIn[leaf.raw]; !ok {
				continue
			}
		}
		if rule.ArgRe != nil {
			matched := false
			for _, v := range leaf.variants {
				if rule.ArgRe.MatchString(v) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		return leaf, true
	}
	return argLeaf{}, false
}

func extractLeaves(raw json.RawMessage) ([]argLeaf, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == jsonrpc.Null {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	var leaves []argLeaf
	walkArgLeaves(doc, "", 0, &leaves)
	return leaves, nil
}

func walkArgLeaves(v any, key string, depth int, out *[]argLeaf) {
	if depth > jsonscan.MaxNestingDepth || len(*out) >= 10000 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		if key != "" {
			*out = append(*out, argLeaf{key: key, valType: "object"})
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := x[k]
			childKey := k
			if key != "" {
				childKey = key + "." + k
			}
			walkArgLeaves(child, childKey, depth+1, out)
		}
	case []any:
		if key != "" {
			*out = append(*out, argLeaf{key: key, valType: "array"})
		}
		for _, child := range x {
			walkArgLeaves(child, key, depth+1, out)
		}
	case string:
		*out = append(*out, argLeaf{
			key:      key,
			valType:  "string",
			raw:      x,
			variants: NormalizeShellAndPolicyVariants(x),
		})
	case json.Number:
		s := x.String()
		*out = append(*out, argLeaf{
			key:      key,
			valType:  "number",
			raw:      s,
			variants: []string{s},
		})
	case bool:
		s := strconv.FormatBool(x)
		*out = append(*out, argLeaf{
			key:      key,
			valType:  "boolean",
			raw:      s,
			variants: []string{s},
		})
	}
}

// NormalizeShellAndPolicyVariants expands common shell evasion obfuscation forms
// ($IFS, octal/hex/backslash escapes, $@, command substitution, brace expansions,
// and Unicode confusables via normalize.ForPolicy) so policy matching catches evasion.
func NormalizeShellAndPolicyVariants(input string) []string {
	if input == "" {
		return []string{""}
	}
	normShell := normalizeShellString(input)
	cands := []string{
		input,
		normShell,
		normalize.ForPolicy(input),
		normalize.ForPolicy(normShell),
		normalize.ForPolicy(policyPreNormalize.Replace(normShell)),
	}
	seen := make(map[string]struct{}, len(cands))
	out := make([]string, 0, len(cands))
	for _, s := range cands {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func normalizeShellString(s string) string {
	out := shellIFSRe.ReplaceAllString(s, " ")
	out = shellPositionalRe.ReplaceAllString(out, "")
	out = shellHomeSlashRe.ReplaceAllString(out, "/")
	out = simpleCmdSubRe.ReplaceAllString(out, "$1")
	out = backtickCmdSubRe.ReplaceAllString(out, "$1")
	out = shellHexRe.ReplaceAllStringFunc(out, func(m string) string {
		if len(m) == 4 {
			if v, err := strconv.ParseUint(m[2:], 16, 8); err == nil {
				return string(rune(v))
			}
		}
		return m
	})
	out = shellOctalRe.ReplaceAllStringFunc(out, func(m string) string {
		if len(m) >= 2 {
			if v, err := strconv.ParseUint(m[1:], 8, 8); err == nil {
				return string(rune(v))
			}
		}
		return m
	})
	out = quoteStripper.Replace(out)
	out = shellEscapeRe.ReplaceAllString(out, "$1")
	out = braceExpansionRe.ReplaceAllStringFunc(out, func(m string) string {
		inner := strings.TrimSuffix(strings.TrimPrefix(m, "{"), "}")
		parts := slices.DeleteFunc(strings.Split(inner, ","), func(p string) bool { return p == "" })
		return strings.Join(parts, " ")
	})
	return normalize.Whitespace(out)
}

func truncateEvidence(s string) string {
	if len(s) <= 80 {
		return s
	}
	return s[:77] + "..."
}

// Decision converts Verdict into a unified Watchman Decision.
func (v Verdict) Decision(transport string) decision.Decision {
	f := finding.Finding{
		ID:               finding.DeterministicID("mcp_tool_policy", v.Tool, v.Rule, v.Field),
		Scanner:          "mcp_tool_policy",
		RuleID:           v.Rule,
		Category:         finding.CategoryContext,
		Severity:         config.SeverityHigh,
		Action:           v.Action,
		Location:         "mcp:tools/call:" + v.Tool,
		Reason:           v.Reason,
		RedactedEvidence: v.Evidence,
	}
	switch v.Action {
	case config.ActionAllow:
		return decision.Allow(transport, "mcp_tool_policy")
	case config.ActionWarn:
		return decision.Warn(transport, "mcp_tool_policy", blockreason.ToolPolicyDeny, v.Reason, f)
	case config.ActionAsk, config.ActionDefer, config.ActionStepUp:
		return decision.RequireApproval(transport, "mcp_tool_policy", v.Reason, f)
	default:
		// Unknown or empty actions always fail closed.
		return decision.Block(transport, "mcp_tool_policy", blockreason.ToolPolicyDeny, v.Reason, f)
	}
}

func validPolicyAction(action string, allowed ...string) bool {
	for _, a := range allowed {
		if action == a {
			return true
		}
	}
	return false
}
