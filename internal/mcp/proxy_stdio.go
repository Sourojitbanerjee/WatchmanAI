// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/killswitch"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/jsonrpc"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/mcp/transport"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/process"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/session"
)

// ProxyOptions configures Watchman's MCP runtime proxy transports.
type ProxyOptions struct {
	Inspector       *Inspector
	Sessions        *session.Store
	SessionID       string
	AgentID         string
	MaxMessageBytes int
	ResponseTimeout time.Duration
	TransportName   string
	ConnRegistry    *killswitch.ConnRegistry
	Sandbox         config.Sandbox
}

type syncMessageWriter struct {
	mu    sync.Mutex
	inner transport.MessageWriter
}

func newSyncWriter(w transport.MessageWriter) *syncMessageWriter {
	return &syncMessageWriter{inner: w}
}

func (sw *syncMessageWriter) WriteMessage(msg []byte) error {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.inner.WriteMessage(msg)
}

// RunStdioProxy mediates newline-delimited MCP JSON-RPC traffic between
// clientIn/clientOut (agent side) and serverIn/serverOut (MCP server side).
func RunStdioProxy(
	ctx context.Context,
	clientIn io.Reader,
	clientOut io.Writer,
	serverIn io.Writer,
	serverOut io.Reader,
	logW io.Writer,
	opts ProxyOptions,
) error {
	maxBytes := opts.MaxMessageBytes
	if maxBytes <= 0 {
		maxBytes = transport.MaxLineSize
	}
	cReader := transport.NewStdioReaderWithLimit(clientIn, maxBytes)
	cWriter := transport.NewStdioWriter(clientOut)
	sReader := transport.NewStdioReaderWithLimit(serverOut, maxBytes)
	sWriter := transport.NewStdioWriter(serverIn)

	var srvReader transport.MessageReader = sReader
	if opts.ResponseTimeout > 0 {
		srvReader = transport.NewTimeoutReader(sReader, opts.ResponseTimeout)
	}
	tName := opts.TransportName
	if tName == "" {
		tName = "mcp_stdio"
	}

	return RunPipeline(ctx, cReader, cWriter, srvReader, sWriter, serverIn, logW, tName, opts)
}

// RunPipeline runs the shared bidirectional mediation loop over abstract
// MessageReader/MessageWriter endpoints so stdio and WebSocket transports share
// identical security inspection, correlation tracking, and lifecycle handling.
func RunPipeline(
	ctx context.Context,
	clientIn transport.MessageReader,
	clientOut transport.MessageWriter,
	serverOut transport.MessageReader,
	serverIn transport.MessageWriter,
	serverInCloser any,
	logW io.Writer,
	transportName string,
	opts ProxyOptions,
) error {
	if opts.Inspector == nil {
		return errors.New("mcp: Inspector is required")
	}
	if logW == nil {
		logW = io.Discard
	}
	safeClientOut := newSyncWriter(clientOut)
	tracker := NewRequestTracker()

	sess, err := resolveProxySession(opts)
	if err != nil {
		return err
	}
	if opts.AgentID != "" {
		if bErr := sess.BindAgent(opts.AgentID); bErr != nil {
			return bErr
		}
	}
	defer func() {
		if opts.Sessions != nil && sess != nil {
			opts.Sessions.Delete(sess.ID())
		}
		if opts.Inspector != nil && opts.Inspector.chains() != nil && sess != nil {
			opts.Inspector.chains().DeleteSession(sess.ID())
		}
	}()

	innerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if opts.ConnRegistry != nil && sess != nil {
		regID := opts.ConnRegistry.Register(sess.ID(), opts.AgentID, cancel)
		defer opts.ConnRegistry.Unregister(regID)
	}

	// Unblock blocking readers when ctx cancels.
	stopClose := context.AfterFunc(innerCtx, func() {
		if c, ok := clientIn.(io.Closer); ok {
			_ = c.Close()
		}
		if c, ok := serverOut.(io.Closer); ok {
			_ = c.Close()
		}
		if c, ok := serverIn.(io.Closer); ok {
			_ = c.Close()
		}
	})
	defer stopClose()

	var (
		clientErr error
		serverErr error
		clientEOF atomic.Bool
		wg        sync.WaitGroup
	)

	// Agent -> Watchman -> Server pump.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			clientEOF.Store(true)
			if c, ok := serverInCloser.(io.Closer); ok {
				// Half-duplex pipe (e.g. child stdin): closing tells server no more requests arrive.
				_ = c.Close()
			} else if tracker.PendingCount() == 0 {
				// Full-duplex connection (e.g. WebSocket) with no outstanding requests to await.
				cancel()
			}
		}()
		for {
			if innerCtx.Err() != nil {
				return
			}
			msg, err := clientIn.ReadMessage()
			if err != nil {
				if !errors.Is(err, io.EOF) && innerCtx.Err() == nil {
					clientErr = err
					_, _ = fmt.Fprintf(logW, "watchman mcp client read error: %s\n", redact.SanitizeLogString(err.Error()))
				}
				return
			}
			dec, outMsg, metas := opts.Inspector.InspectRequest(innerCtx, sess, msg, transportName)
			if !dec.Allowed {
				writeBlockedJSONRPCReplies(safeClientOut, metas, dec)
				if dec.ReasonCode == blockreason.MCPParseError || dec.ReasonCode == blockreason.RequestBodyInspectionLimit {
					// If raw request didn't produce parsed metas, try recovering top-level id safely.
					if len(metas) == 0 {
						id := recoverTopID(msg)
						errReply := jsonrpc.BuildErrorResponse(id, jsonrpc.CodePolicyBlocked, dec.Summary)
						_ = safeClientOut.WriteMessage(errReply)
					}
				}
				continue
			}

			for _, m := range metas {
				tracker.Track(m)
			}
			if err := serverIn.WriteMessage(outMsg); err != nil {
				if innerCtx.Err() == nil {
					clientErr = fmt.Errorf("forwarding to upstream MCP server: %w", err)
				}
				cancel()
				return
			}
		}
	}()

	// Server -> Watchman -> Agent pump.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			if innerCtx.Err() != nil {
				return
			}
			msg, err := serverOut.ReadMessage()
			if err != nil {
				if errors.Is(err, transport.ErrResponseTimeout) {
					for _, pending := range tracker.DrainPending() {
						reply := jsonrpc.BuildErrorResponse(pending.ID, jsonrpc.CodeInternalError, "watchman: upstream MCP response timed out")
						_ = safeClientOut.WriteMessage(reply)
					}
					_, _ = fmt.Fprintln(logW, "watchman mcp upstream response timeout")
					serverErr = err
					return
				}
				if !errors.Is(err, io.EOF) && innerCtx.Err() == nil {
					serverErr = err
					_, _ = fmt.Fprintf(logW, "watchman mcp server read error: %s\n", redact.SanitizeLogString(err.Error()))
				}
				// Notify any pending callers if upstream aborted abruptly.
				for _, pending := range tracker.DrainPending() {
					reply := jsonrpc.BuildErrorResponse(pending.ID, jsonrpc.CodeInternalError, "watchman: upstream MCP connection closed")
					_ = safeClientOut.WriteMessage(reply)
				}
				return
			}
			dec, outMsg := opts.Inspector.InspectResponse(innerCtx, sess, msg, tracker, transportName)
			if !dec.Allowed {
				id := recoverTopID(msg)
				if len(id) > 0 && string(id) != jsonrpc.Null {
					errReply := jsonrpc.BuildErrorResponse(id, jsonrpc.CodePolicyBlocked, "watchman blocked MCP response: "+string(dec.ReasonCode))
					_ = safeClientOut.WriteMessage(errReply)
				}
				if serverInCloser == nil && clientEOF.Load() && tracker.PendingCount() == 0 {
					return
				}
				continue
			}
			if err := safeClientOut.WriteMessage(outMsg); err != nil {
				if innerCtx.Err() == nil {
					serverErr = fmt.Errorf("writing to MCP client: %w", err)
				}
				return
			}
			if serverInCloser == nil && clientEOF.Load() && tracker.PendingCount() == 0 {
				return
			}
		}
	}()

	wg.Wait()
	if serverErr != nil {
		return serverErr
	}
	return clientErr
}

// RunStdioSubprocess launches command(args...) as a supervised child MCP server
// over stdio pipes with process-group cleanup, sanitized environment, and OS
// resource limits where supported, mediating all JSON-RPC traffic through Watchman.
func RunStdioSubprocess(
	ctx context.Context,
	clientIn io.Reader,
	clientOut io.Writer,
	logW io.Writer,
	command string,
	args []string,
	opts ProxyOptions,
) error {
	if command == "" {
		return errors.New("mcp subprocess command required")
	}
	if logW == nil {
		logW = io.Discard
	}
	if opts.SessionID == "" {
		if sid, serr := session.NewOpaqueID(); serr == nil {
			opts.SessionID = sid
		}
	}
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	mp, err := process.Start(subCtx, process.Spec{
		Command:      command,
		Args:         args,
		UsePipes:     true,
		Sandbox:      opts.Sandbox,
		ConnRegistry: opts.ConnRegistry,
		SessionID:    opts.SessionID,
		AgentID:      opts.AgentID,
	})
	if err != nil {
		return fmt.Errorf("start mcp subprocess %q: %w", command, err)
	}

	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		_, _ = io.Copy(logW, io.LimitReader(mp.StderrPipe(), 1024*1024))
	}()

	proxyErr := RunStdioProxy(subCtx, clientIn, clientOut, mp.StdinPipe(), mp.StdoutPipe(), logW, opts)
	cancel()
	waitErr := mp.Stop(context.Background())

	select {
	case <-stderrDone:
	case <-time.After(500 * time.Millisecond):
		_ = mp.StderrPipe().Close()
	}

	if proxyErr != nil {
		return proxyErr
	}
	if waitErr != nil && ctx.Err() == nil {
		return fmt.Errorf("mcp subprocess exited: %w", waitErr)
	}
	return nil
}

func resolveProxySession(opts ProxyOptions) (*session.State, error) {
	id := opts.SessionID
	if id == "" {
		gen, err := session.NewOpaqueID()
		if err != nil {
			return nil, err
		}
		id = gen
	}
	if opts.Sessions != nil {
		return opts.Sessions.GetOrCreate(id)
	}
	st := session.NewStore(session.StoreOptions{MaxSessions: 4})
	return st.GetOrCreate(id)
}

func writeBlockedJSONRPCReplies(w transport.MessageWriter, metas []RequestMeta, dec decision.Decision) {
	msg := fmt.Sprintf("blocked by watchman (%s): %s", dec.ReasonCode, dec.Summary)
	if apvID := dec.Metadata[decision.MetaApprovalID]; apvID != "" && dec.Verdict == decision.VerdictRequireApproval {
		msg = fmt.Sprintf("approval required (%s): run watchman approve grant %s (%s)", dec.ReasonCode, apvID, dec.Summary)
	}
	wrote := false
	for _, m := range metas {
		if len(m.ID) == 0 || string(m.ID) == jsonrpc.Null {
			continue
		}
		reply := jsonrpc.BuildErrorResponse(m.ID, jsonrpc.CodePolicyBlocked, msg)
		_ = w.WriteMessage(reply)
		wrote = true
	}
	if !wrote && len(metas) == 0 {
		// Unparsed/error envelope already handled by caller if id recoverable.
	}
}

func recoverTopID(raw []byte) json.RawMessage {
	var env struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return nil
	}
	id := []byte(strings.TrimSpace(string(env.ID)))
	if len(id) == 0 || string(id) == jsonrpc.Null || len(id) > 512 {
		return nil
	}
	switch id[0] {
	case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
	default:
		return nil
	}
	if !json.Valid(id) {
		return nil
	}
	return json.RawMessage(id)
}
