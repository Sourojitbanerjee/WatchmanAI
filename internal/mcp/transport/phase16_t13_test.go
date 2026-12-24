// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestPhase16T13MCPTransportMetadataSSRFFloor verifies the L-06 floor across
// the default dialer, HTTP/SSE client, and WebSocket client: private loopback
// upstreams remain allowed for operator-configured MCP servers, while cloud
// metadata, link-local, IPv4-mapped, and NAT64/6to4-style metadata addresses
// are blocked before any connection attempt.
func TestPhase16T13MCPTransportMetadataSSRFFloor(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	dial := DefaultSafeDialContext()
	for _, addr := range []string{
		"169.254.169.254:80",
		"[fe80::1]:80",
		"[::ffff:169.254.169.254]:80",
		"[::ffff:127.0.0.1]:80",
		"[fd00:ec2::254]:80",
		"[100.100.100.200]:80",
	} {
		if conn, err := dial(ctx, "tcp", addr); err == nil {
			_ = conn.Close()
			t.Fatalf("default MCP dialer accepted prohibited address %s", addr)
		}
	}

	httpClient := NewHTTPClient("http://169.254.169.254/latest/meta-data/", nil)
	if _, err := httpClient.SendMessage(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); err == nil {
		t.Fatal("MCP HTTP client allowed cloud metadata destination")
	}
	if _, err := DialWS(ctx, "ws://169.254.169.254:80/mcp", nil); err == nil {
		t.Fatal("MCP WebSocket client allowed cloud metadata destination")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, aerr := ln.Accept()
		if aerr == nil {
			_ = conn.Close()
		}
	}()
	conn, err := dial(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("default MCP dialer must allow operator-configured private loopback upstream: %v", err)
	}
	_ = conn.Close()
}
