// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"net"
	"testing"
	"time"
)

func TestLimitListenerBoundsConcurrentConnectionsAndReleasesSlots(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := newLimitListener(rawLn, 2)
	defer ln.Close()

	type acceptRes struct {
		c   net.Conn
		err error
	}
	accepted := make(chan acceptRes, 4)
	go func() {
		for {
			c, err := ln.Accept()
			accepted <- acceptRes{c: c, err: err}
			if err != nil {
				return
			}
		}
	}()

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	a1 := <-accepted
	if a1.err != nil {
		t.Fatal(a1.err)
	}
	a2 := <-accepted
	if a2.err != nil {
		t.Fatal(a2.err)
	}

	// 3rd connection must wait until one of the active server conns is closed.
	c3, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()

	select {
	case extra := <-accepted:
		t.Fatalf("expected 3rd connection to be held until slot release, got %+v", extra)
	case <-time.After(50 * time.Millisecond):
	}

	// Closing a1.c frees a slot so a3 is accepted.
	_ = a1.c.Close()
	select {
	case a3 := <-accepted:
		if a3.err != nil {
			t.Fatalf("expected 3rd accept after slot release, got err=%v", a3.err)
		}
		_ = a3.c.Close()
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for 3rd connection after slot release")
	}
	_ = a2.c.Close()
}
