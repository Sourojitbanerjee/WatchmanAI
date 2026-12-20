// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/network"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/protocol"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/responseencoding"
)

var (
	// ErrStreamNotSupported indicates HTTP 405 on GET SSE stream open.
	ErrStreamNotSupported = errors.New("server does not support GET SSE stream")
	// ErrCompressedResponse indicates an unsupported or unsafe compressed upstream payload.
	ErrCompressedResponse = errors.New("compressed response cannot be inspected safely")
	// ErrNonSSEStreamResponse indicates GET stream did not return text/event-stream.
	ErrNonSSEStreamResponse = errors.New("GET stream response is not text/event-stream")
	// ErrUpstreamRequestFailed sanitizes raw transport errors without leaking upstream bytes.
	ErrUpstreamRequestFailed = errors.New("upstream HTTP request failed")
)

const mcpProtocolVersionHeader = "Mcp-Protocol-Version"

// IsSSEContentType reports whether Content-Type specifies text/event-stream.
func IsSSEContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(contentType))
	return err == nil && strings.EqualFold(mediaType, "text/event-stream")
}

// ExpectsReply reports whether msg is a JSON-RPC request expecting a reply.
func ExpectsReply(msg []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(msg, &fields) != nil {
		return false
	}
	id := bytes.TrimSpace(fields["id"])
	return fields["method"] != nil && len(id) > 0 && string(id) != "null"
}

// HTTPClient speaks MCP Streamable HTTP (POST JSON/SSE + session tracking + GET SSE).
type HTTPClient struct {
	url             string
	headers         http.Header
	client          *http.Client
	maxBodyBytes    int64
	sessionMu       sync.Mutex
	sessionID       string
	protocolVersion string
}

// NewHTTPClient creates an HTTPClient with compression, redirects, and env proxy disabled.
func NewHTTPClient(rawURL string, headers http.Header) *HTTPClient {
	return NewHTTPClientWithDialer(rawURL, headers, nil)
}

// NewHTTPClientWithDialer creates an HTTPClient backed by dialContext (used for pinned SSRF dialing).
// safeDefaultDialContext validates resolved addresses and pins the dial while
// allowing operator-configured private MCP servers (non-overridable metadata,
// link-local, multicast, unspecified, and zone destinations stay blocked).
func safeDefaultDialContext() func(ctx context.Context, network, addr string) (net.Conn, error) {
	return DefaultSafeDialContext()
}

// DefaultSafeDialContext returns a pinned, validated dial function used when a
// caller does not supply one explicitly.
func DefaultSafeDialContext() func(ctx context.Context, network, addr string) (net.Conn, error) {
	return network.NewPinnedDialer(network.NewResolver(network.ResolverConfig{
		Policy: &network.AddressPolicy{AllowPrivate: true},
	})).DialContext
}

func NewHTTPClientWithDialer(rawURL string, headers http.Header, dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) *HTTPClient {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableCompression = true
	tr.Proxy = nil
	if dialContext == nil {
		dialContext = safeDefaultDialContext()
	}
	tr.DialContext = dialContext
	return &HTTPClient{
		url:          rawURL,
		headers:      headers.Clone(),
		maxBodyBytes: MaxLineSize,
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// SessionID returns the negotiated Mcp-Session-Id header value.
func (c *HTTPClient) SessionID() string {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	return c.sessionID
}

// ProtocolVersion returns the learned MCP protocol version.
func (c *HTTPClient) ProtocolVersion() string {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	return c.protocolVersion
}

// SetProtocolVersion stores the negotiated protocol version learned from initialize responses.
func (c *HTTPClient) SetProtocolVersion(ver string) {
	c.sessionMu.Lock()
	c.protocolVersion = strings.TrimSpace(ver)
	c.sessionMu.Unlock()
}

// SendMessage POSTs a JSON-RPC message and returns a bounded MessageReader for its reply.
func (c *HTTPClient) SendMessage(ctx context.Context, msg []byte) (MessageReader, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(msg))
	if err != nil {
		return nil, fmt.Errorf("creating HTTP request: %w", err)
	}
	for k, vals := range c.headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	responseencoding.RequestIdentity(req.Header)
	req.Header.Del("Mcp-Session-Id")

	isInit := isInitializeRequest(msg)
	c.sessionMu.Lock()
	if isInit {
		c.sessionID = ""
		c.protocolVersion = ""
	}
	if c.protocolVersion != "" {
		req.Header.Set(mcpProtocolVersionHeader, c.protocolVersion)
	}
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	c.sessionMu.Unlock()

	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %w", ErrUpstreamRequestFailed, err)
	}
	if verr := protocol.ValidateResponse(resp); verr != nil {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("upstream MCP HTTP response rejected: %w", verr)
	}

	if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" {
		c.sessionMu.Lock()
		c.sessionID = sid
		c.sessionMu.Unlock()
	}

	if (resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent) && !ExpectsReply(msg) {
		_ = resp.Body.Close()
		return &emptyReader{}, nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d: redirects disabled for security", resp.StatusCode)
	}
	if responseencoding.HasNonIdentityContentEncoding(resp.Header) {
		if err := responseencoding.DecodeResponse(resp); err != nil {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("%w: %w", ErrCompressedResponse, err)
		}
	}

	limit := c.maxBodyBytes
	if limit <= 0 {
		limit = MaxLineSize
	}

	if IsSSEContentType(resp.Header.Get("Content-Type")) {
		if resp.StatusCode >= 400 {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("upstream HTTP %d on SSE endpoint", resp.StatusCode)
		}
		return &closingSSEReader{sse: NewSSEReaderWithLimit(resp.Body, int(limit)), body: resp.Body}, nil
	}

	return &singleHTTPReader{body: resp.Body, limit: limit, status: resp.StatusCode}, nil
}

// OpenStream opens a GET SSE channel to listen for server-initiated notifications.
func (c *HTTPClient) OpenStream(ctx context.Context) (io.ReadCloser, MessageReader, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, nil, err
	}
	for k, vals := range c.headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Accept", "text/event-stream")
	responseencoding.RequestIdentity(req.Header)
	c.sessionMu.Lock()
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	if c.protocolVersion != "" {
		req.Header.Set(mcpProtocolVersionHeader, c.protocolVersion)
	}
	c.sessionMu.Unlock()

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrUpstreamRequestFailed, err)
	}
	if verr := protocol.ValidateResponse(resp); verr != nil {
		_ = resp.Body.Close()
		return nil, nil, fmt.Errorf("upstream MCP stream response rejected: %w", verr)
	}
	if resp.StatusCode == http.StatusMethodNotAllowed {
		_ = resp.Body.Close()
		return nil, nil, ErrStreamNotSupported
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, nil, fmt.Errorf("GET stream HTTP %d", resp.StatusCode)
	}
	if !IsSSEContentType(resp.Header.Get("Content-Type")) {
		_ = resp.Body.Close()
		return nil, nil, ErrNonSSEStreamResponse
	}
	return resp.Body, &closingSSEReader{sse: NewSSEReader(resp.Body), body: resp.Body}, nil
}

// CloseSession sends DELETE to cleanly terminate an upstream MCP HTTP session.
func (c *HTTPClient) CloseSession(ctx context.Context) error {
	sid := c.SessionID()
	if sid == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return err
	}
	for k, vals := range c.headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func isInitializeRequest(msg []byte) bool {
	var env struct {
		Method string          `json:"method"`
		ID     json.RawMessage `json:"id"`
	}
	if json.Unmarshal(msg, &env) != nil {
		return false
	}
	id := bytes.TrimSpace(env.ID)
	return env.Method == "initialize" && len(id) > 0 && string(id) != "null"
}

type emptyReader struct{}

func (e *emptyReader) ReadMessage() ([]byte, error) { return nil, io.EOF }
func (e *emptyReader) Close() error                 { return nil }

type singleHTTPReader struct {
	body   io.ReadCloser
	limit  int64
	status int
	done   bool
}

func (r *singleHTTPReader) ReadMessage() ([]byte, error) {
	if r.done {
		return nil, io.EOF
	}
	r.done = true
	defer r.body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.body, r.limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIncompleteResponse, err)
	}
	if int64(len(raw)) > r.limit {
		return nil, fmt.Errorf("%w (%d bytes)", ErrMessageTooLarge, r.limit)
	}
	trimmed := bytes.TrimSpace(raw)
	if r.status >= 400 {
		// Permit JSON-RPC error payloads on 4xx only if valid JSON-RPC UTF-8; otherwise error cleanly.
		if !utf8.Valid(trimmed) || !json.Valid(trimmed) {
			return nil, fmt.Errorf("upstream returned HTTP %d", r.status)
		}
		var env map[string]any
		if json.Unmarshal(trimmed, &env) != nil || env["jsonrpc"] != "2.0" {
			return nil, fmt.Errorf("upstream returned HTTP %d", r.status)
		}
	}
	if len(trimmed) == 0 {
		return nil, io.EOF
	}
	if !utf8.Valid(trimmed) {
		return nil, errors.New("upstream HTTP response is not valid UTF-8")
	}
	return trimmed, nil
}

func (r *singleHTTPReader) Close() error { return r.body.Close() }

type closingSSEReader struct {
	sse  *SSEReader
	body io.ReadCloser
}

// IsSSEStream reports that this reader yields individual SSE event payloads.
func (c *closingSSEReader) IsSSEStream() bool { return true }

// IsSSEStreamReader reports whether reader yields individual SSE events.
func IsSSEStreamReader(reader MessageReader) bool {
	if reader == nil {
		return false
	}
	marker, ok := reader.(interface{ IsSSEStream() bool })
	return ok && marker.IsSSEStream()
}

func (c *closingSSEReader) ReadMessage() ([]byte, error) {
	return c.sse.ReadMessage()
}

func (c *closingSSEReader) Close() error {
	return c.body.Close()
}
