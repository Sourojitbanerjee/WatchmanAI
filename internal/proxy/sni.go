// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const maxClientHelloPeek = 32 * 1024

// peekedConn replays already-peeked bytes before reading from the underlying net.Conn.
type peekedConn struct {
	net.Conn
	prefix []byte
	offset int
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if c.offset < len(c.prefix) {
		n := copy(p, c.prefix[c.offset:])
		c.offset += n
		return n, nil
	}
	return c.Conn.Read(p)
}

// inspectConnectSNI verifies the first record on an un-terminated CONNECT client
// connection matches targetHost before forwarding traffic to upstream.
// Returns a replayable net.Conn wrapping clientConn.
func inspectConnectSNI(clientConn net.Conn, targetHost string, requireTLS bool) (net.Conn, error) {
	br := bufio.NewReaderSize(clientConn, maxClientHelloPeek)
	header, err := br.Peek(5)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("peek TLS ClientHello: %w", err)
	}
	bufferedLen := br.Buffered()
	// Ensure we consume at least the TLS record length up to maxClientHelloPeek.
	isTLSHandshake := len(header) >= 5 && header[0] == 0x16 // TLS handshake content type
	if !isTLSHandshake {
		if requireTLS {
			return nil, errors.New("non-TLS traffic rejected on CONNECT tunnel (sni_require_tls=true)")
		}
		peeked, _ := br.Peek(bufferedLen)
		return &peekedConn{Conn: clientConn, prefix: append([]byte(nil), peeked...)}, nil
	}

	recLen := int(binary.BigEndian.Uint16(header[3:5]))
	totalNeed := 5 + recLen
	if totalNeed > maxClientHelloPeek {
		totalNeed = maxClientHelloPeek
	}
	recBytes, err := br.Peek(totalNeed)
	if err != nil && len(recBytes) < 9 {
		return nil, fmt.Errorf("incomplete TLS ClientHello: %w", err)
	}

	normTarget := normalizeSNIHost(targetHost)
	if !validSNIHost(normTarget) && net.ParseIP(normTarget) == nil {
		return nil, errors.New("invalid CONNECT target host for TLS verification")
	}
	sni, hasSNI := parseClientHelloSNI(recBytes)
	if net.ParseIP(normTarget) != nil {
		// RFC 6066 forbids IP literals in SNI. If SNI is set alongside an IP target, reject domain fronting!
		if hasSNI && (!validSNIHost(normalizeSNIHost(sni)) || normalizeSNIHost(sni) != normTarget) {
			return nil, fmt.Errorf("SNI %q smuggled against IP target %q", sni, targetHost)
		}
	} else if !hasSNI || !validSNIHost(normalizeSNIHost(sni)) || normalizeSNIHost(sni) != normTarget {
		return nil, fmt.Errorf("TLS SNI %q does not match CONNECT host %q", sni, targetHost)
	}

	return &peekedConn{Conn: clientConn, prefix: append([]byte(nil), recBytes...)}, nil
}

func normalizeSNIHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

// validSNIHost accepts only bounded ASCII DNS-style hostnames (labels of
// letters, digits, '-', '_' separated by single dots). IP literals are handled
// separately by the caller.
func validSNIHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labelLen := 0
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			labelLen++
			if labelLen > 63 {
				return false
			}
		case c == '.':
			if labelLen == 0 {
				return false
			}
			labelLen = 0
		default:
			return false
		}
	}
	return labelLen > 0
}

// parseClientHelloSNI extracts SNI server_name (extension 0x0000) from a TLS
// handshake record without decrypting or completing the handshake. It fails
// closed on truncated records, duplicate SNI extensions, multiple/ambiguous
// server_name entries, and malformed hostnames.
func parseClientHelloSNI(rec []byte) (string, bool) {
	if len(rec) < 43 || rec[0] != 0x16 || rec[5] != 0x01 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if 5+recLen > len(rec) {
		return "", false
	}
	hsLen := int(rec[6])<<16 | int(rec[7])<<8 | int(rec[8])
	if 4+hsLen > recLen {
		return "", false
	}
	// Record(5) + HandshakeHdr(4) + Version(2) + Random(32) = byte 43.
	pos := 43
	if pos >= len(rec) {
		return "", false
	}
	// SessionID
	sessLen := int(rec[pos])
	pos += 1 + sessLen
	if pos+2 > len(rec) {
		return "", false
	}
	// CipherSuites
	csLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(rec) {
		return "", false
	}
	// CompressionMethods
	cmLen := int(rec[pos])
	pos += 1 + cmLen
	if pos+2 > len(rec) {
		return "", false
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	if extTotalLen == 0 {
		return "", false
	}
	if pos+extTotalLen > 5+recLen || pos+extTotalLen > len(rec) {
		return "", false
	}
	extEnd := pos + extTotalLen
	found := false
	var foundHost string
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(rec[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(rec[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return "", false
		}
		if extType == 0x0000 {
			if found {
				return "", false
			}
			if extLen < 5 {
				return "", false
			}
			listLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
			if listLen != extLen-2 || listLen < 3 {
				return "", false
			}
			listPos := pos + 2
			nameType := rec[listPos]
			nameLen := int(binary.BigEndian.Uint16(rec[listPos+1 : listPos+3]))
			if nameType != 0x00 || nameLen == 0 || listPos+3+nameLen != pos+extLen {
				return "", false
			}
			host := string(rec[listPos+3 : listPos+3+nameLen])
			if !validSNIHost(normalizeSNIHost(host)) {
				return "", false
			}
			found = true
			foundHost = host
		}
		pos += extLen
	}
	if pos != extEnd || !found {
		return "", false
	}
	return foundHost, true
}
