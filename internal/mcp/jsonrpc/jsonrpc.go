// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package jsonrpc implements strict JSON-RPC 2.0 parsing, schema-key alias
// validation, bounded extraction, and safe error-response framing for MCP and A2A.
package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/jsonscan"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/a2amethods"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/normalize"
)

const (
	// Version is the required JSON-RPC version string.
	Version = "2.0"
	// Null represents the JSON literal null.
	Null = "null"

	// DefaultMaxDepth caps JSON nesting to protect parser stacks and extractors.
	DefaultMaxDepth = jsonscan.MaxNestingDepth
	// DefaultMaxNodes caps extracted leaves to bound CPU/memory on adversarial payloads.
	DefaultMaxNodes = 10000
	// JSON-RPC standard error codes.
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	CodePolicyBlocked  = -32001
	CodeHeaderMismatch = -32020
)

// MethodKind classifies an inspected JSON-RPC method cleanly while still
// letting unknown methods pass through deterministic policy evaluation.
type MethodKind string

const (
	MethodInitialize     MethodKind = "initialize"
	MethodInitialized    MethodKind = "notifications/initialized"
	MethodToolsList      MethodKind = "tools/list"
	MethodToolsCall      MethodKind = "tools/call"
	MethodResourcesList  MethodKind = "resources/list"
	MethodResourcesRead  MethodKind = "resources/read"
	MethodPromptsList    MethodKind = "prompts/list"
	MethodPromptsGet     MethodKind = "prompts/get"
	MethodSamplingCreate MethodKind = "sampling/createMessage"
	MethodRootsList      MethodKind = "roots/list"
	MethodPing           MethodKind = "ping"
	MethodNotification   MethodKind = "notification"
	MethodA2A            MethodKind = "a2a"
	MethodUnknown        MethodKind = "unknown"
)

// Envelope represents one JSON-RPC 2.0 request, notification, or response.
type Envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error payload.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// ToolCallParams represents params of MCP tools/call.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
}

// ContentBlock models an MCP result content block.
type ContentBlock struct {
	Type        string            `json:"type"`
	Text        string            `json:"text,omitempty"`
	Resource    *ResourceContents `json:"resource,omitempty"`
	Name        string            `json:"name,omitempty"`
	Title       string            `json:"title,omitempty"`
	Description string            `json:"description,omitempty"`
	Data        string            `json:"data,omitempty"`
	Blob        string            `json:"blob,omitempty"`
	Raw         string            `json:"raw,omitempty"`
	MimeType    string            `json:"mimeType,omitempty"`
	MediaType   string            `json:"mediaType,omitempty"`
}

// ResourceContents models embedded MCP resource data.
type ResourceContents struct {
	URI      string `json:"uri,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"`
}

// ClassifyMethod categorizes a JSON-RPC method string without rejecting future/custom methods.
func ClassifyMethod(method string) MethodKind {
	m := strings.TrimSpace(method)
	switch m {
	case "initialize":
		return MethodInitialize
	case "notifications/initialized":
		return MethodInitialized
	case "tools/list":
		return MethodToolsList
	case "tools/call":
		return MethodToolsCall
	case "resources/list":
		return MethodResourcesList
	case "resources/read":
		return MethodResourcesRead
	case "prompts/list":
		return MethodPromptsList
	case "prompts/get":
		return MethodPromptsGet
	case "sampling/createMessage":
		return MethodSamplingCreate
	case "roots/list":
		return MethodRootsList
	case "ping":
		return MethodPing
	}
	if a2amethods.Is(m) {
		return MethodA2A
	}
	if strings.HasPrefix(m, "notifications/") {
		return MethodNotification
	}
	return MethodUnknown
}

// IsRequest reports whether env is a JSON-RPC request or notification.
func (e Envelope) IsRequest() bool {
	return strings.TrimSpace(e.Method) != ""
}

// IsNotification reports whether env is a request with no non-null ID.
func (e Envelope) IsNotification() bool {
	if !e.IsRequest() {
		return false
	}
	id := bytes.TrimSpace(e.ID)
	return len(id) == 0 || string(id) == Null
}

// IsResponse reports whether env carries a result or error without a method.
func (e Envelope) IsResponse() bool {
	return e.Method == "" && (len(bytes.TrimSpace(e.Result)) > 0 || len(bytes.TrimSpace(e.Error)) > 0)
}

// ValidateMessage performs strict UTF-8, nesting-depth, duplicate-key,
// trailing-token, and schema-key alias validation on a JSON-RPC frame or batch.
func ValidateMessage(raw []byte, maxDepth int) error {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("empty JSON-RPC payload")
	}
	if !utf8.Valid(trimmed) {
		return errors.New("JSON-RPC payload is not valid UTF-8")
	}
	if err := jsonscan.ValidateKeys(trimmed, maxDepth); err != nil {
		return err
	}
	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return err
		}
		if len(batch) == 0 {
			return errors.New("empty JSON-RPC batch")
		}
		for i, item := range batch {
			it := bytes.TrimSpace(item)
			if len(it) == 0 || it[0] != '{' {
				return fmt.Errorf("batch element %d is not a JSON-RPC object", i)
			}
			if err := validateObjectSchemaKeys(it); err != nil {
				return err
			}
		}
		return nil
	}
	if trimmed[0] != '{' {
		return errors.New("JSON-RPC payload must be an object or batch array")
	}
	return validateObjectSchemaKeys(trimmed)
}

func validateObjectSchemaKeys(data []byte) error {
	if err := jsonscan.RejectCaseFoldedAliases(data, "jsonrpc", "id", "method", "params", "result", "error"); err != nil {
		return err
	}
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}
	if env.JSONRPC != Version {
		return fmt.Errorf("unsupported jsonrpc version %q (expected %q)", env.JSONRPC, Version)
	}
	idTrim := bytes.TrimSpace(env.ID)
	if len(idTrim) > 0 && string(idTrim) != Null {
		if len(idTrim) > 512 {
			return errors.New("JSON-RPC id exceeds maximum length")
		}
		switch idTrim[0] {
		case '"':
			var idStr string
			if err := json.Unmarshal(idTrim, &idStr); err != nil {
				return errors.New("invalid JSON-RPC string id")
			}
		case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if err := jsonscan.RejectUnsafeNumbers(idTrim); err != nil {
				return fmt.Errorf("invalid JSON-RPC numeric id: %w", err)
			}
		default:
			return errors.New("JSON-RPC id must be a string, number, or null")
		}
	}
	if len(bytes.TrimSpace(env.Error)) > 0 && string(bytes.TrimSpace(env.Error)) != Null {
		if err := jsonscan.RejectCaseFoldedAliases(env.Error, "code", "message", "data"); err != nil {
			return err
		}
	}
	if len(bytes.TrimSpace(env.Params)) > 0 && bytes.TrimSpace(env.Params)[0] == '{' {
		switch env.Method {
		case "tools/call":
			if err := jsonscan.RejectCaseFoldedAliases(env.Params, "name", "arguments", "_meta"); err != nil {
				return err
			}
		case "resources/read":
			if err := jsonscan.RejectCaseFoldedAliases(env.Params, "uri", "_meta"); err != nil {
				return err
			}
		case "prompts/get":
			if err := jsonscan.RejectCaseFoldedAliases(env.Params, "name", "arguments", "_meta"); err != nil {
				return err
			}
		}
	}
	resTrim := bytes.TrimSpace(env.Result)
	if len(resTrim) > 0 && resTrim[0] == '{' {
		if err := jsonscan.RejectCaseFoldedAliases(resTrim, "tools", "content", "structuredContent", "resources", "prompts", "protocolVersion", "capabilities"); err != nil {
			return err
		}
	}
	return nil
}

// ExtractResult collects classified string/URL leaves and keys up to bounded node count.
type ExtractResult struct {
	Texts          []FieldValue
	URLs           []FieldValue
	Keys           []string
	BudgetExceeded bool
}

// FieldValue pairs an inspectable value with its dotted JSON key path.
type FieldValue struct {
	Path  string
	Value string
}

// ExtractFields walks arbitrary JSON payloads up to maxDepth/maxNodes, preserving
// unknown fields so new protocol extensions are never invisible to Watchman.
func ExtractFields(raw []byte, maxDepth, maxNodes int) (ExtractResult, error) {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	if maxNodes <= 0 {
		maxNodes = DefaultMaxNodes
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == Null {
		return ExtractResult{}, nil
	}
	if !utf8.Valid(trimmed) {
		return ExtractResult{}, errors.New("JSON is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return ExtractResult{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return ExtractResult{}, fmt.Errorf("trailing tokens after JSON value: %w", err)
		}
		return ExtractResult{}, errors.New("trailing tokens after JSON value")
	}
	var out ExtractResult
	nodes := 0
	walkValue(doc, "", 0, maxDepth, maxNodes, &nodes, &out)
	return out, nil
}

func walkValue(v any, path string, depth, maxDepth, maxNodes int, nodes *int, out *ExtractResult) {
	if out.BudgetExceeded {
		return
	}
	*nodes++
	if *nodes > maxNodes || depth > maxDepth {
		out.BudgetExceeded = true
		return
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := x[k]
			if len(out.Keys) < maxNodes {
				out.Keys = append(out.Keys, k)
			}
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			if len(childPath) > 512 {
				childPath = childPath[:512]
			}
			walkValue(child, childPath, depth+1, maxDepth, maxNodes, nodes, out)
			if out.BudgetExceeded {
				return
			}
		}
	case []any:
		for i, child := range x {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			walkValue(child, childPath, depth+1, maxDepth, maxNodes, nodes, out)
			if out.BudgetExceeded {
				return
			}
		}
	case string:
		fv := FieldValue{Path: path, Value: x}
		if looksLikeURL(path, x) {
			out.URLs = append(out.URLs, fv)
		}
		out.Texts = append(out.Texts, fv)
	case json.Number:
		// Numeric leaves are carried for canary/character-code checks via Texts.
		out.Texts = append(out.Texts, FieldValue{Path: path, Value: x.String()})
	}
}

func looksLikeURL(path, s string) bool {
	if normalize.HasHierarchicalScheme(s) {
		return true
	}
	lowerVal := strings.ToLower(strings.TrimSpace(s))
	if idx := strings.IndexByte(lowerVal, ':'); idx > 0 && idx < 12 {
		switch lowerVal[:idx] {
		case "data", "javascript", "file", "gopher", "ftp", "ws", "wss":
			return true
		}
	}
	lowerPath := strings.ToLower(path)
	return (strings.HasSuffix(lowerPath, ".url") || strings.HasSuffix(lowerPath, ".uri") ||
		lowerPath == "url" || lowerPath == "uri" || strings.HasSuffix(lowerPath, ".href")) &&
		(strings.Contains(lowerVal, "://") || strings.Contains(lowerVal, ":"))
}

// ParseMessages parses a single JSON-RPC object or batch array into Envelopes.
// It rejects invalid UTF-8, trailing tokens, and duplicate keys so that the
// parsed envelope cannot differ from the raw bytes inspected by policy.
func ParseMessages(raw []byte) ([]Envelope, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, errors.New("empty JSON-RPC message")
	}
	if !utf8.Valid(trimmed) {
		return nil, false, errors.New("JSON is not valid UTF-8")
	}
	if err := jsonscan.RejectDuplicateKeys(trimmed); err != nil {
		return nil, trimmed[0] == '[', err
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, true, err
		}
		out := make([]Envelope, 0, len(items))
		for _, item := range items {
			var env Envelope
			if err := json.Unmarshal(item, &env); err != nil {
				return nil, true, err
			}
			out = append(out, env)
		}
		return out, true, nil
	}
	var env Envelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, false, err
	}
	return []Envelope{env}, false, nil
}

// BuildErrorResponse constructs a sanitized JSON-RPC 2.0 error reply.
func BuildErrorResponse(id json.RawMessage, code int, message string) []byte {
	cleanID := bytes.TrimSpace(id)
	if len(cleanID) == 0 {
		cleanID = []byte(Null)
	}
	payload := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   RPCError        `json:"error"`
	}{
		JSONRPC: Version,
		ID:      cleanID,
		Error: RPCError{
			Code:    code,
			Message: sanitizeErrText(message),
		},
	}
	b, _ := json.Marshal(payload)
	return b
}

func sanitizeErrText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || (r >= 0 && r < 0x20 && r != '\t') || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "request blocked by watchman"
	}
	return out
}
