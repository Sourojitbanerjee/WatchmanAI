// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/transport"
)

// RunWSProxy bridges a stdio MCP client (agent) to an upstream WebSocket MCP server,
// inspecting all frames bidirectionally via Watchman.
func RunWSProxy(
	ctx context.Context,
	clientIn io.Reader,
	clientOut io.Writer,
	logW io.Writer,
	upstreamURL string,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	opts ProxyOptions,
) error {
	if opts.Inspector == nil {
		return fmt.Errorf("mcp ws proxy: inspector is required")
	}
	wsConn, err := transport.DialWS(ctx, upstreamURL, dialContext)
	if err != nil {
		return err
	}
	defer wsConn.Close()

	maxBytes := opts.MaxMessageBytes
	if maxBytes <= 0 {
		maxBytes = transport.MaxLineSize
	}
	cReader := transport.NewStdioReaderWithLimit(clientIn, maxBytes)
	cWriter := transport.NewStdioWriter(clientOut)

	var srvReader transport.MessageReader = wsConn
	if opts.ResponseTimeout > 0 {
		srvReader = transport.NewTimeoutReader(wsConn, opts.ResponseTimeout)
	}
	tName := opts.TransportName
	if tName == "" {
		tName = "mcp_ws"
	}

	return RunPipeline(ctx, cReader, cWriter, srvReader, wsConn, nil, logW, tName, opts)
}
