// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package contract implements signed Learn-and-Lock behavioral contracts for AI
// agents. Operators learn observed MCP methods, tool names, and destination
// hosts from verified flight-recorder evidence, sign the contract with an
// Ed25519 key (purpose contract-compile-signing), and enforce drift blocking
// at runtime.
package contract

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/atomicfile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/finding"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/signing"
)

const (
	// SchemaID identifies the Watchman behavioral contract format.
	SchemaID = "watchman.contract/v1"
	// MaxContractBytes bounds loaded contract files.
	MaxContractBytes = 2 * 1024 * 1024
	sigDomainPrefix  = "watchman-contract-v1\x00"
)

// Contract declares the learned behavioral envelope for an agent or runtime.
type Contract struct {
	Schema     string   `json:"schema"`
	AgentID    string   `json:"agent_id,omitempty"`
	CreatedAt  string   `json:"created_at"`
	Methods    []string `json:"allowed_methods,omitempty"`
	Tools      []string `json:"allowed_tools,omitempty"`
	Domains    []string `json:"allowed_domains,omitempty"`
	KeyID      string   `json:"key_id,omitempty"`
	Signature  string   `json:"signature,omitempty"`
	mu         sync.RWMutex
	methodSet  map[string]struct{}
	toolSet    map[string]struct{}
	domainList []string
}

type unsignedBody struct {
	Schema    string   `json:"schema"`
	AgentID   string   `json:"agent_id,omitempty"`
	CreatedAt string   `json:"created_at"`
	Methods   []string `json:"allowed_methods,omitempty"`
	Tools     []string `json:"allowed_tools,omitempty"`
	Domains   []string `json:"allowed_domains,omitempty"`
}

// LearnFromEvidence builds an unsigned Contract from verified receipts in dir.
func LearnFromEvidence(dir, agentID string, trusted []ed25519.PublicKey, requireSig bool) (*Contract, error) {
	res, err := evidence.VerifyPath(dir, evidence.VerifyOptions{
		TrustedPublicKeys: trusted,
		RequireSignature:  requireSig,
	})
	if err != nil {
		return nil, fmt.Errorf("contract learn: verify evidence: %w", err)
	}
	if res.Status == evidence.StatusInvalid || res.Status == evidence.StatusUntrusted {
		return nil, fmt.Errorf("contract learn: refusing to learn from %s evidence (%s)", res.Status, res.Summary)
	}
	methods := make(map[string]struct{})
	tools := make(map[string]struct{})
	domains := make(map[string]struct{})
	for _, ev := range res.Events {
		r := ev.Receipt
		if agentID != "" && r.AgentID != "" && r.AgentID != agentID {
			continue
		}
		if r.RequestedOperation != "" {
			op := strings.TrimSpace(r.RequestedOperation)
			if strings.HasPrefix(op, "tools/call:") {
				tool := strings.TrimSpace(strings.TrimPrefix(op, "tools/call:"))
				if tool != "" {
					tools[tool] = struct{}{}
				}
				methods["tools/call"] = struct{}{}
			} else {
				methods[op] = struct{}{}
			}
		}
		if host := extractHost(r.Target); host != "" {
			domains[host] = struct{}{}
		}
	}
	c := &Contract{
		Schema:    SchemaID,
		AgentID:   strings.TrimSpace(agentID),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Methods:   sortedKeys(methods),
		Tools:     sortedKeys(tools),
		Domains:   sortedKeys(domains),
	}
	c.compile()
	return c, nil
}

// CanonicalBytes returns the deterministic RFC 8785 JCS payload covered by Signature.
func (c *Contract) CanonicalBytes() ([]byte, error) {
	if c == nil {
		return nil, errors.New("contract: nil contract")
	}
	raw, err := json.Marshal(unsignedBody{
		Schema:    c.Schema,
		AgentID:   c.AgentID,
		CreatedAt: c.CreatedAt,
		Methods:   sortedCopy(c.Methods),
		Tools:     sortedCopy(c.Tools),
		Domains:   sortedCopy(c.Domains),
	})
	if err != nil {
		return nil, err
	}
	canon, err := evidence.CanonicalizeJCS(raw)
	if err != nil {
		return nil, fmt.Errorf("contract canonicalize: %w", err)
	}
	return canon, nil
}

// Sign signs the contract's canonical JCS digest using priv (Ed25519).
func (c *Contract) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("contract: invalid Ed25519 private key")
	}
	if c.Schema == "" {
		c.Schema = SchemaID
	}
	if c.CreatedAt == "" {
		c.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	c.Methods = sortedCopy(c.Methods)
	c.Tools = sortedCopy(c.Tools)
	c.Domains = sortedCopy(c.Domains)
	canon, err := c.CanonicalBytes()
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	fp, err := signing.Fingerprint(pub)
	if err != nil {
		return err
	}
	msg := append([]byte(sigDomainPrefix), canon...)
	sig := ed25519.Sign(priv, msg)
	c.KeyID = fp
	c.Signature = base64.StdEncoding.EncodeToString(sig)
	c.compile()
	return nil
}

// Verify checks the contract schema and verifies its Ed25519 signature against pub.
func (c *Contract) Verify(pub ed25519.PublicKey) error {
	if c == nil {
		return errors.New("contract: nil contract")
	}
	if c.Schema != SchemaID {
		return fmt.Errorf("contract: unsupported schema %q", c.Schema)
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("contract: invalid Ed25519 public key")
	}
	if strings.TrimSpace(c.Signature) == "" {
		return errors.New("contract: missing signature")
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("contract: malformed Ed25519 signature")
	}
	canon, err := c.CanonicalBytes()
	if err != nil {
		return err
	}
	msg := append([]byte(sigDomainPrefix), canon...)
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("contract: signature verification failed")
	}
	if c.KeyID != "" {
		fp, err := signing.Fingerprint(pub)
		if err != nil {
			return err
		}
		if c.KeyID != fp {
			return fmt.Errorf("contract: key_id mismatch (%s != %s)", c.KeyID, fp)
		}
	}
	c.compile()
	return nil
}

// Load reads a contract file, optionally verifying its Ed25519 signature when pubKeyPath is set.
func Load(path, pubKeyPath string) (*Contract, error) {
	raw, err := securefile.Read(filepath.Clean(path), securefile.Options{
		MaxBytes:      MaxContractBytes,
		RejectSymlink: true,
	})
	if err != nil {
		return nil, fmt.Errorf("read contract %q: %w", path, err)
	}
	var c Contract
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("decode contract %q: %w", path, err)
	}
	if c.Schema != SchemaID {
		return nil, fmt.Errorf("contract %q: unsupported schema %q", path, c.Schema)
	}
	if strings.TrimSpace(pubKeyPath) != "" {
		pub, err := signing.LoadPublicKey(pubKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load contract public key: %w", err)
		}
		if err := c.Verify(pub); err != nil {
			return nil, err
		}
	}
	c.compile()
	return &c, nil
}

// Save writes the contract deterministically with owner-writable permissions.
func (c *Contract) Save(path string) error {
	if c == nil {
		return errors.New("contract: nil contract")
	}
	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return atomicfile.Write(filepath.Clean(path), out, 0o644)
}

func (c *Contract) compile() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.compileLocked()
}

func (c *Contract) compileLocked() {
	c.methodSet = make(map[string]struct{}, len(c.Methods))
	for _, m := range c.Methods {
		if t := strings.TrimSpace(m); t != "" {
			c.methodSet[t] = struct{}{}
		}
	}
	c.toolSet = make(map[string]struct{}, len(c.Tools))
	for _, t := range c.Tools {
		if s := strings.TrimSpace(t); s != "" {
			c.toolSet[s] = struct{}{}
		}
	}
	c.domainList = make([]string, 0, len(c.Domains))
	for _, d := range c.Domains {
		if s := strings.ToLower(strings.TrimSpace(d)); s != "" {
			c.domainList = append(c.domainList, s)
		}
	}
}

func (c *Contract) ensureCompiled() {
	c.mu.RLock()
	ready := (len(c.Methods) == 0 || c.methodSet != nil) &&
		(len(c.Tools) == 0 || c.toolSet != nil) &&
		(len(c.Domains) == 0 || c.domainList != nil)
	c.mu.RUnlock()
	if !ready {
		c.compile()
	}
}

// CheckMethod enforces that method is in the contract's allowed_methods list when non-empty.
func (c *Contract) CheckMethod(method, transport, action string) decision.Decision {
	if c == nil || len(c.Methods) == 0 {
		return decision.Allow(transport, "contract")
	}
	c.ensureCompiled()
	m := strings.TrimSpace(method)
	if m == "" || m == "initialize" || m == "notifications/initialized" || m == "ping" {
		return decision.Allow(transport, "contract")
	}
	c.mu.RLock()
	_, ok := c.methodSet[m]
	c.mu.RUnlock()
	if ok {
		return decision.Allow(transport, "contract")
	}
	return violationDecision(transport, action, "contract_method_drift",
		fmt.Sprintf("MCP method %q is outside the locked behavioral contract", m))
}

// CheckToolCall enforces that toolName is in the contract's allowed_tools list when non-empty.
func (c *Contract) CheckToolCall(toolName, transport, action string) decision.Decision {
	if c == nil || len(c.Tools) == 0 {
		return decision.Allow(transport, "contract")
	}
	c.ensureCompiled()
	t := strings.TrimSpace(toolName)
	c.mu.RLock()
	_, ok := c.toolSet[t]
	c.mu.RUnlock()
	if ok {
		return decision.Allow(transport, "contract")
	}
	return violationDecision(transport, action, "contract_tool_drift",
		fmt.Sprintf("MCP tool %q is outside the locked behavioral contract", t))
}

// CheckTarget enforces that the target hostname matches allowed_domains when non-empty.
func (c *Contract) CheckTarget(target, transport, action string) decision.Decision {
	if c == nil || len(c.Domains) == 0 {
		return decision.Allow(transport, "contract")
	}
	c.ensureCompiled()
	host := extractHost(target)
	if host == "" {
		return decision.Allow(transport, "contract")
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, pat := range c.domainList {
		if pat == host || (strings.HasPrefix(pat, "*.") && strings.HasSuffix(host, pat[1:])) {
			return decision.Allow(transport, "contract")
		}
	}
	return violationDecision(transport, action, "contract_domain_drift",
		fmt.Sprintf("destination host %q is outside the locked behavioral contract", host))
}

func violationDecision(transport, action, ruleID, msg string) decision.Decision {
	if action == "" {
		action = config.ActionBlock
	}
	f := finding.Finding{
		ID:       finding.DeterministicID("contract", ruleID, msg),
		Scanner:  "contract",
		RuleID:   ruleID,
		Category: finding.CategoryContext,
		Severity: config.SeverityHigh,
		Action:   action,
		Location: "contract:" + ruleID,
		Reason:   msg,
	}
	if action == config.ActionWarn {
		return decision.Warn(transport, "contract", blockreason.ContractViolation, msg, f)
	}
	return decision.Block(transport, "contract", blockreason.ContractViolation, msg, f)
}

func extractHost(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if !strings.ContainsAny(t, " /\\") && strings.Contains(t, ".") {
		return strings.ToLower(strings.TrimSuffix(t, "."))
	}
	return ""
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
