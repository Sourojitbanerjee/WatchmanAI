// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// rejectYAMLAmbiguities rejects YAML anchors/aliases, merge keys, complex
// mapping keys, duplicate mapping keys, and excessive nesting before decoding.
// These features make configuration provenance and precedence non-obvious.
func rejectYAMLAmbiguities(doc *yaml.Node) error {
	nodes := 0
	var walk func(n *yaml.Node, depth int) error
	walk = func(n *yaml.Node, depth int) error {
		if n == nil {
			return nil
		}
		nodes++
		if nodes > 200000 {
			return fmt.Errorf("YAML document exceeds node limit")
		}
		if depth > 64 {
			return fmt.Errorf("YAML nesting depth exceeds limit")
		}
		if n.Alias != nil || n.Kind == yaml.AliasNode {
			return fmt.Errorf("YAML aliases and anchors are not supported")
		}
		if n.Anchor != "" {
			return fmt.Errorf("YAML anchors are not supported")
		}
		if n.Kind == yaml.MappingNode {
			if len(n.Content)%2 != 0 {
				return fmt.Errorf("malformed YAML mapping")
			}
			seen := make(map[string]struct{}, len(n.Content)/2)
			for i := 0; i+1 < len(n.Content); i += 2 {
				key := n.Content[i]
				val := n.Content[i+1]
				if key.Kind != yaml.ScalarNode {
					return fmt.Errorf("complex YAML mapping keys are not supported")
				}
				if key.Value == "<<" || key.Tag == "!!merge" {
					return fmt.Errorf("YAML merge keys are not supported")
				}
				if _, dup := seen[key.Value]; dup {
					return fmt.Errorf("duplicate YAML mapping key %q", key.Value)
				}
				seen[key.Value] = struct{}{}
				if err := walk(val, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		for _, child := range n.Content {
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(doc, 0)
}

// validateRawPolicyIntegrity checks operator-supplied policy rules before
// defaults are merged. It rejects attempts to redefine immutable core safety
// patterns and duplicate or contradictory rules.
func (c *Config) validateRawPolicyIntegrity() error {
	coreResponse := make(map[string]struct{})
	for _, p := range CoreResponsePatterns() {
		coreResponse[strings.ToLower(strings.TrimSpace(p.Name))] = struct{}{}
	}
	for i, p := range c.DLP.Patterns {
		if IsCoreDLPPatternName(p.Name) {
			return fmt.Errorf("dlp.patterns[%d] (%s): immutable core DLP pattern cannot be overridden", i, p.Name)
		}
	}
	for i, p := range c.ResponseScanning.Patterns {
		if _, isCore := coreResponse[strings.ToLower(strings.TrimSpace(p.Name))]; isCore {
			return fmt.Errorf("response_scanning.patterns[%d] (%s): immutable core response pattern cannot be overridden", i, p.Name)
		}
	}
	return c.validatePolicyIntegrity()
}

// validatePolicyIntegrity rejects duplicate and directly contradictory policy
// rules so policy evaluation order cannot become ambiguous.
func (c *Config) validatePolicyIntegrity() error {
	// DLP pattern names must be unique (case-insensitive).
	dlpNames := make(map[string]int, len(c.DLP.Patterns))
	for i, p := range c.DLP.Patterns {
		key := strings.ToLower(strings.TrimSpace(p.Name))
		if key == "" {
			continue
		}
		if prev, dup := dlpNames[key]; dup {
			return fmt.Errorf("dlp.patterns[%d] (%s) duplicates dlp.patterns[%d]", i, p.Name, prev)
		}
		dlpNames[key] = i
	}

	// Response pattern names must be unique (case-insensitive).
	respNames := make(map[string]int, len(c.ResponseScanning.Patterns))
	for i, p := range c.ResponseScanning.Patterns {
		key := strings.ToLower(strings.TrimSpace(p.Name))
		if key == "" {
			continue
		}
		if prev, dup := respNames[key]; dup {
			return fmt.Errorf("response_scanning.patterns[%d] (%s) duplicates response_scanning.patterns[%d]", i, p.Name, prev)
		}
		respNames[key] = i
	}

	// Suppress entries are exact rule/path exception pairs; duplicates are
	// contradictory configuration noise and can hide an overly broad exception.
	suppress := make(map[string]int, len(c.Suppress))
	for i, s := range c.Suppress {
		key := strings.TrimSpace(s.Rule) + "\x00" + strings.TrimSpace(s.Path)
		if prev, dup := suppress[key]; dup {
			return fmt.Errorf("suppress[%d] duplicates suppress[%d] for rule %q path %q", i, prev, s.Rule, s.Path)
		}
		suppress[key] = i
	}

	// Tool-chain pattern names must be unique.
	chainNames := make(map[string]int, len(c.ToolChainDetection.Patterns))
	for i, p := range c.ToolChainDetection.Patterns {
		key := strings.ToLower(strings.TrimSpace(p.Name))
		if key == "" {
			continue
		}
		if prev, dup := chainNames[key]; dup {
			return fmt.Errorf("tool_chain_detection.patterns[%d] (%s) duplicates patterns[%d]", i, p.Name, prev)
		}
		chainNames[key] = i
	}

	// request_policy rule names must be unique and identical match criteria must
	// not map to different actions (first-match ambiguity / policy confusion).
	if c.RequestPolicy != nil {
		names := make(map[string]int, len(c.RequestPolicy.Rules))
		type matcherAction struct {
			index  int
			action string
		}
		matchers := make(map[string]matcherAction, len(c.RequestPolicy.Rules))
		for i, r := range c.RequestPolicy.Rules {
			keyName := strings.ToLower(strings.TrimSpace(r.Name))
			if keyName != "" {
				if prev, dup := names[keyName]; dup {
					return fmt.Errorf("request_policy.rules[%d] (%s) duplicates rules[%d]", i, r.Name, prev)
				}
				names[keyName] = i
			}
			key := requestPolicyMatcherKey(r)
			if prev, dup := matchers[key]; dup {
				if !strings.EqualFold(strings.TrimSpace(prev.action), strings.TrimSpace(r.Action)) || r.Shadow || c.RequestPolicy.Rules[prev.index].Shadow {
					return fmt.Errorf("request_policy.rules[%d] (%s) conflicts with rules[%d] (%s) for the same matcher", i, r.Name, prev.index, c.RequestPolicy.Rules[prev.index].Name)
				}
				return fmt.Errorf("request_policy.rules[%d] (%s) duplicates rules[%d] (%s)", i, r.Name, prev.index, c.RequestPolicy.Rules[prev.index].Name)
			}
			matchers[key] = matcherAction{index: i, action: r.Action}
		}
	}

	// mcp_tool_policy rule match criteria must not duplicate or conflict.
	names := make(map[string]int, len(c.MCPToolPolicy.Rules))
	type mcpMatchAction struct {
		index  int
		action string
	}
	matchers := make(map[string]mcpMatchAction, len(c.MCPToolPolicy.Rules))
	for i, r := range c.MCPToolPolicy.Rules {
		keyName := strings.ToLower(strings.TrimSpace(r.Tool)) + "\x00" + strings.TrimSpace(r.ArgKey) + "\x00" + strings.Join(normalizedStrings(r.ArgValueIn), ",")
		if r.ArgPattern == "" && r.ArgType == "" {
			if prev, dup := names[keyName]; dup {
				if !strings.EqualFold(strings.TrimSpace(c.MCPToolPolicy.Rules[prev].Action), strings.TrimSpace(r.Action)) {
					return fmt.Errorf("mcp_tool_policy.rules[%d] conflicts with rules[%d] for the same tool/argument matcher", i, prev)
				}
				return fmt.Errorf("mcp_tool_policy.rules[%d] duplicates rules[%d]", i, prev)
			}
			names[keyName] = i
		}
		key := mcpToolMatcherKey(r)
		if prev, dup := matchers[key]; dup {
			if !strings.EqualFold(strings.TrimSpace(prev.action), strings.TrimSpace(r.Action)) {
				return fmt.Errorf("mcp_tool_policy.rules[%d] conflicts with rules[%d] for the same tool/argument matcher", i, prev.index)
			}
			return fmt.Errorf("mcp_tool_policy.rules[%d] duplicates rules[%d]", i, prev.index)
		}
		matchers[key] = mcpMatchAction{index: i, action: r.Action}
	}
	return nil
}

func normalizedStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, strings.TrimSpace(v))
	}
	sort.Strings(out)
	return out
}

func normalizedHosts(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, strings.ToLower(strings.TrimSpace(v)))
	}
	sort.Strings(out)
	return out
}

func normalizedMethods(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, strings.ToUpper(strings.TrimSpace(v)))
	}
	sort.Strings(out)
	return out
}

func requestPolicyMatcherKey(r RequestPolicyRule) string {
	return strings.Join([]string{
		strings.Join(normalizedHosts(r.Route.Hosts), ","),
		strings.Join(normalizedMethods(r.Route.Methods), ","),
		strings.TrimSpace(r.Route.PathPrefix),
		strings.TrimSpace(r.Route.PathPattern),
		strings.ToLower(strings.TrimSpace(r.Route.ContentType)),
		strings.ToLower(strings.TrimSpace(r.GraphQLOperation)),
		strings.TrimSpace(r.GraphQLFieldPattern),
		strings.TrimSpace(r.DiscriminatorField),
		strings.Join(normalizedStrings(r.DiscriminatorValues), ","),
	}, "\x00")
}

func mcpToolMatcherKey(r ToolPolicyRule) string {
	return strings.Join([]string{
		strings.TrimSpace(r.Tool),
		strings.TrimSpace(r.ArgPattern),
		strings.TrimSpace(r.ArgKey),
		strings.TrimSpace(r.ArgType),
		strings.Join(normalizedStrings(r.ArgValueIn), ","),
	}, "\x00")
}
