// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"errors"
	"net"
	"sync"
	"time"
)

const defaultMetricsMaxConns = 128

// limitListener wraps a net.Listener and bounds simultaneously accepted
// connections using a semaphore channel so unbounded clients cannot exhaust
// file descriptors or goroutines on the metrics endpoint.
type limitListener struct {
	net.Listener
	sem       chan struct{}
	closeOnce sync.Once
	done      chan struct{}
}

func newLimitListener(ln net.Listener, maxConns int) net.Listener {
	if ln == nil {
		return nil
	}
	if maxConns <= 0 {
		maxConns = defaultMetricsMaxConns
	}
	return &limitListener{
		Listener: ln,
		sem:      make(chan struct{}, maxConns),
		done:     make(chan struct{}),
	}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case l.sem <- struct{}{}:
	}

	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			time.Sleep(5 * time.Millisecond)
		}
		return nil, err
	}
	return &limitListenerConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limitListener) Close() error {
	err := l.Listener.Close()
	l.closeOnce.Do(func() { close(l.done) })
	return err
}

type limitListenerConn struct {
	net.Conn
	releaseOnce sync.Once
	release     func()
}

func (c *limitListenerConn) Close() error {
	err := c.Conn.Close()
	c.releaseOnce.Do(c.release)
	return err
}
