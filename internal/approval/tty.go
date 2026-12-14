// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package approval

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
)

// IsTTY reports whether stdin is an interactive character device.
func IsTTY() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// SanitizeTerminalText escapes C0/C1 control characters and Unicode bidi
// override runes before displaying untrusted request fields in TTY prompts.
func SanitizeTerminalText(s string, maxRunes int) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if maxRunes > 0 && count >= maxRunes {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || isBidiRune(r) || (!unicode.IsPrint(r) && r != ' ') {
			fmt.Fprintf(&b, `\u%04X`, r)
		} else {
			b.WriteRune(r)
		}
		count++
	}
	return b.String()
}

func isBidiRune(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C
}

// PromptOptions configures an interactive terminal confirmation prompt.
type PromptOptions struct {
	In      io.Reader
	Out     io.Writer
	IsTTY   bool
	Timeout time.Duration
}

// PromptTTY presents rec to an interactive operator and returns true only if
// the operator explicitly confirms with "y <confirm_code>" or "y". Non-TTY
// streams, EOF, timeouts, or mismatched codes always fail closed (false).
func PromptTTY(ctx context.Context, rec Record, opts PromptOptions) (bool, error) {
	if !opts.IsTTY {
		return false, errors.New("approval TTY prompt refused on non-interactive stdin")
	}
	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	out := opts.Out
	if out == nil {
		out = os.Stderr
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	_, _ = fmt.Fprintf(out, "\n=== WATCHMAN APPROVAL REQUIRED ===\n")
	_, _ = fmt.Fprintf(out, "ID:        %s\n", SanitizeTerminalText(rec.ID, 64))
	if rec.Binding.AgentID != "" {
		_, _ = fmt.Fprintf(out, "Agent:     %s\n", SanitizeTerminalText(rec.Binding.AgentID, 64))
	}
	_, _ = fmt.Fprintf(out, "Transport: %s\n", SanitizeTerminalText(rec.Binding.Transport, 32))
	_, _ = fmt.Fprintf(out, "Action:    %s\n", SanitizeTerminalText(rec.Binding.Action, 128))
	if rec.Binding.Target != "" {
		_, _ = fmt.Fprintf(out, "Target:    %s\n", SanitizeTerminalText(rec.Binding.Target, 128))
	}
	if rec.Reason != "" {
		_, _ = fmt.Fprintf(out, "Reason:    %s\n", SanitizeTerminalText(rec.Reason, 160))
	}
	_, _ = fmt.Fprintf(out, "Approve single execution by entering 'y %s' (or 'n' to deny) [%ds timeout]: ",
		SanitizeTerminalText(rec.ConfirmCode, 32), int(timeout.Seconds()))

	lineCh := make(chan string, 1)
	go func() {
		r := bufio.NewReader(in)
		line, err := r.ReadString('\n')
		if err != nil {
			close(lineCh)
			return
		}
		lineCh <- strings.TrimSpace(line)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		_, _ = fmt.Fprintln(out, "-> Denied (cancelled).")
		return false, ctx.Err()
	case <-timer.C:
		_, _ = fmt.Fprintln(out, "-> Denied (timeout).")
		return false, ErrExpired
	case ans, ok := <-lineCh:
		if !ok {
			_, _ = fmt.Fprintln(out, "-> Denied (EOF).")
			return false, errors.New("terminal input closed")
		}
		if strings.EqualFold(ans, "y "+rec.ConfirmCode) {
			_, _ = fmt.Fprintln(out, "-> Approved (single-use).")
			return true, nil
		}
		_, _ = fmt.Fprintln(out, "-> Denied.")
		return false, nil
	}
}
