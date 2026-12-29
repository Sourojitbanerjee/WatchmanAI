// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
)

func TestAdminLimitListenerCapsConcurrentConnections(t *testing.T) {
	t.Parallel()

	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := newLimitListener(baseLn, 2)
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	c1, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()

	s1 := <-accepted
	s2 := <-accepted
	defer func() { _ = s1.Close() }()
	defer func() { _ = s2.Close() }()

	c3, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c3.Close() }()

	select {
	case s3 := <-accepted:
		_ = s3.Close()
		t.Fatal("admin listener accepted connection beyond cap")
	case <-time.After(100 * time.Millisecond):
	}

	_ = s1.Close()
	select {
	case s3 := <-accepted:
		_ = s3.Close()
	case <-time.After(time.Second):
		t.Fatal("admin listener failed to release connection slot")
	}
}

func TestContainReleaseFlagValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"neither provided", []string{"release"}, "exactly one"},
		{"both provided", []string{"release", "--target", "s1", "--session-ref", "sref_00"}, "exactly one"},
		{"session-ref with agent scope", []string{"release", "--scope", "agent", "--session-ref", "sref_00"}, "--scope session"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := ContainCmd()
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("args=%v: err=%v, want substring %q", tc.args, err, tc.want)
			}
		})
	}
}

func TestAdminMaxConnsBounds(t *testing.T) {
	t.Parallel()

	if got := adminMaxConns(nil); got != defaultAdminMaxConns {
		t.Fatalf("nil cfg: got %d, want %d", got, defaultAdminMaxConns)
	}
	cfg := config.Defaults()
	cfg.RuntimeLimits.MaxConcurrentConnections = 0
	if got := adminMaxConns(cfg); got != defaultAdminMaxConns {
		t.Fatalf("zero max conns: got %d, want %d", got, defaultAdminMaxConns)
	}
	cfg.RuntimeLimits.MaxConcurrentConnections = 32
	if got := adminMaxConns(cfg); got != 32 {
		t.Fatalf("small max conns: got %d, want 32", got)
	}
	cfg.RuntimeLimits.MaxConcurrentConnections = 4096
	if got := adminMaxConns(cfg); got != defaultAdminMaxConns {
		t.Fatalf("large max conns: got %d, want %d", got, defaultAdminMaxConns)
	}
}
