// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/gobwas/ws"
	gobwasutil "github.com/gobwas/ws/wsutil"

	wswrap "github.com/Sourojitbanerjee/WatchmanAI/internal/wsutil"
)

// WSClient implements MessageReader and MessageWriter over an RFC 6455 WebSocket.
// Binary frames are rejected fail-closed; fragmented text frames are bounded by MaxLineSize.
type WSClient struct {
	conn              net.Conn
	r                 io.Reader
	isServer          bool
	frag              wswrap.FragmentState
	peerClosedCleanly bool
	writeMu           sync.Mutex
	closeOnce         sync.Once
	closed            atomic.Bool
}

// DialWS connects to ws:// or wss:// upstream URL using an optional custom dialer.
func DialWS(ctx context.Context, rawURL string, dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) (*WSClient, error) {
	if dialContext == nil {
		dialContext = safeDefaultDialContext()
	}
	dialer := ws.Dialer{NetDial: dialContext}
	conn, br, _, err := dialer.Dial(ctx, rawURL)
	if err != nil {
		return nil, fmt.Errorf("ws dial %s: %w", redactWSURL(rawURL), sanitizeDialErr(err))
	}
	var reader io.Reader = conn
	if br != nil {
		reader = br
	}
	return &WSClient{
		conn: conn,
		r:    reader,
		frag: wswrap.FragmentState{MaxBytes: MaxLineSize},
	}, nil
}

// NewWSClientFromConn wraps an accepted or connected WebSocket net.Conn.
func NewWSClientFromConn(conn net.Conn, isServer bool) *WSClient {
	return &WSClient{
		conn:     conn,
		r:        conn,
		isServer: isServer,
		frag:     wswrap.FragmentState{MaxBytes: MaxLineSize},
	}
}

// ReadMessage reads the next valid UTF-8 text frame/reassembled message.
func (c *WSClient) ReadMessage() ([]byte, error) {
	for {
		hdr, err := ws.ReadHeader(c.r)
		if err != nil {
			if c.closed.Load() || (errors.Is(err, io.EOF) && !c.frag.Active) {
				return nil, io.EOF
			}
			return nil, fmt.Errorf("%w: reading ws header: %w", ErrIncompleteResponse, err)
		}
		maxLen := c.frag.MaxBytes
		if maxLen <= 0 {
			maxLen = MaxLineSize
		}
		// Remote peer is a client when this endpoint is the server role.
		fromClient := c.isServer
		if closeCode, closeReason := wswrap.ValidateFrameHeader(hdr, fromClient, int64(maxLen)); closeCode != 0 {
			c.writeClose(closeCode, closeReason)
			if closeCode == ws.StatusMessageTooBig {
				return nil, fmt.Errorf("%w: frame length %d > %d", ErrMessageTooLarge, hdr.Length, maxLen)
			}
			return nil, fmt.Errorf("ws protocol error: %s", closeReason)
		}
		payload := make([]byte, int(hdr.Length))
		if len(payload) > 0 {
			if _, err := io.ReadFull(c.r, payload); err != nil {
				if c.closed.Load() {
					return nil, io.EOF
				}
				return nil, fmt.Errorf("%w: reading ws payload: %w", ErrIncompleteResponse, err)
			}
		}
		if hdr.Masked {
			ws.Cipher(payload, hdr.Mask, 0)
		}
		if hdr.OpCode.IsControl() {
			switch hdr.OpCode {
			case ws.OpClose:
				if closeCode, closeReason := wswrap.ValidateClosePayload(payload); closeCode != 0 {
					c.writeClose(closeCode, closeReason)
					return nil, fmt.Errorf("ws close frame error: %s", closeReason)
				}
				c.writeClose(ws.StatusNormalClosure, "")
				if c.frag.Active {
					return nil, fmt.Errorf("%w: close interrupted fragmented frame", ErrIncompleteResponse)
				}
				code, _ := ws.ParseCloseFrameData(payload)
				c.peerClosedCleanly = code == ws.StatusNormalClosure || code == ws.StatusGoingAway || len(payload) == 0
				return nil, io.EOF
			case ws.OpPing:
				c.writeMu.Lock()
				pongErr := c.writeRaw(ws.OpPong, payload)
				c.writeMu.Unlock()
				if pongErr != nil {
					return nil, fmt.Errorf("writing pong: %w", pongErr)
				}
			}
			continue
		}
		if hdr.OpCode == ws.OpBinary || (hdr.OpCode == ws.OpContinuation && c.frag.Active && c.frag.Opcode == ws.OpBinary) {
			c.writeClose(ws.StatusPolicyViolation, "binary frames not permitted")
			return nil, errors.New("mcp ws: binary frame rejected")
		}
		complete, msg, closeCode, closeReason := c.frag.Process(hdr, payload)
		if closeCode != 0 {
			c.writeClose(closeCode, closeReason)
			return nil, fmt.Errorf("ws fragment error: %s", closeReason)
		}
		if !complete {
			continue
		}
		if !utf8.Valid(msg) {
			c.writeClose(ws.StatusInvalidFramePayloadData, "invalid UTF-8")
			return nil, errors.New("mcp ws: invalid UTF-8 payload")
		}
		out := make([]byte, len(msg))
		copy(out, msg)
		return out, nil
	}
}

// WriteMessage writes a single UTF-8 WebSocket text message.
func (c *WSClient) WriteMessage(msg []byte) error {
	maxLen := c.frag.MaxBytes
	if maxLen <= 0 {
		maxLen = MaxLineSize
	}
	if len(msg) > maxLen {
		return fmt.Errorf("%w (%d > %d)", ErrMessageTooLarge, len(msg), maxLen)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeRaw(ws.OpText, msg)
}

// PeerClosedCleanly reports whether the peer sent a valid close frame before EOF.
func (c *WSClient) PeerClosedCleanly() bool {
	return c.peerClosedCleanly
}

// Close sends a clean WebSocket close frame once and closes the socket.
func (c *WSClient) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() {
		c.writeClose(ws.StatusNormalClosure, "")
	})
	return c.conn.Close()
}

func (c *WSClient) writeClose(code ws.StatusCode, reason string) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isServer {
		wswrap.WriteCloseFrame(c.conn, code, reason)
	} else {
		wswrap.WriteClientCloseFrame(c.conn, code, reason)
	}
}

func (c *WSClient) writeRaw(op ws.OpCode, payload []byte) error {
	if c.isServer {
		return gobwasutil.WriteServerMessage(c.conn, op, payload)
	}
	return gobwasutil.WriteClientMessage(c.conn, op, payload)
}

func redactWSURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid>"
	}
	if u.Opaque != "" {
		return u.Scheme + ":<redacted>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func sanitizeDialErr(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s: %w", urlErr.Op, urlErr.Err)
	}
	return err
}
