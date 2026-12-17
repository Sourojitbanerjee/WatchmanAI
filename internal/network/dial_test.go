// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package network

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func countingListener(t *testing.T) (net.Listener, *atomic.Int32, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return ln, &accepts, port
}

func loopbackResolver(stub *stubResolver) *SecureResolver {
	return NewResolver(ResolverConfig{
		Resolver: stub,
		Timeout:  time.Second,
		Policy: &AddressPolicy{
			Allow: func(a netip.Addr) bool {
				return a == netip.MustParseAddr("127.0.0.1") ||
					a == netip.MustParseAddr("127.0.0.2") ||
					a == netip.MustParseAddr("::1")
			},
		},
	})
}

func waitForAccepts(t *testing.T, accepts *atomic.Int32) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for accepts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
}

func TestPinnedDialerBlocksPrivateMetadataAndEncodings(t *testing.T) {
	t.Parallel()
	ln, accepts, port := countingListener(t)
	_ = ln
	d := NewPinnedDialer(NewResolver(ResolverConfig{Resolver: &stubResolver{}, Timeout: time.Second}))

	for _, host := range []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1",
		"169.254.169.254", "168.63.129.16", "100.100.100.200", "0.0.0.0",
		"::1", "::ffff:127.0.0.1", "fe80::1%eth0", "fd00:ec2::254",
		"64:ff9b::169.254.169.254", "2002:a9fe:a9fe::1",
	} {
		addr := net.JoinHostPort(host, port)
		_, err := d.DialContext(context.Background(), "tcp", addr)
		if err == nil {
			t.Fatalf("dial to %s unexpectedly succeeded", host)
		}
		var de *DialError
		if !errors.As(err, &de) {
			t.Fatalf("dial to %s returned non-DialError: %T %v", host, err, err)
		}
	}
	for _, legacy := range []string{"0x7f000001", "2130706433", "0177.0.0.1", "127.1", "017700000001"} {
		_, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort(legacy, port))
		var de *DialError
		if !errors.As(err, &de) || de.Reason != "invalid_target" {
			t.Fatalf("legacy host %s: got %v, want invalid_target", legacy, err)
		}
	}
	if accepts.Load() != 0 {
		t.Fatalf("blocked dial reached listener: accepts=%d", accepts.Load())
	}
}

func TestPinnedDialerConnectsOnlyToValidatedAddress(t *testing.T) {
	t.Parallel()
	_, accepts, port := countingListener(t)
	stub := &stubResolver{}
	stub.set("fixture.test", "127.0.0.1")
	d := NewPinnedDialer(loopbackResolver(stub))

	conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("fixture.test", port))
	if err != nil {
		t.Fatalf("first validated dial failed: %v", err)
	}
	_ = conn.Close()
	waitForAccepts(t, accepts)
	if accepts.Load() == 0 {
		t.Fatal("validated dial did not reach listener")
	}

	// DNS answer changes to a metadata address: the next dial must fail closed
	// and never touch the local listener.
	stub.set("fixture.test", "169.254.169.254")
	before := accepts.Load()
	_, err = d.DialContext(context.Background(), "tcp", net.JoinHostPort("fixture.test", port))
	var de *DialError
	if !errors.As(err, &de) || de.Reason != "ssrf_metadata" {
		t.Fatalf("rebound metadata answer: got %v, want ssrf_metadata", err)
	}
	if accepts.Load() != before {
		t.Fatalf("blocked rebound dial reached listener")
	}

	// Mixed public + private answers must fail closed before dialing anything,
	// even under a policy that explicitly allows the private fixture address.
	stub.set("mixed.test", "93.184.216.34", "127.0.0.1")
	before = accepts.Load()
	strictDialer := NewPinnedDialer(NewResolver(ResolverConfig{Resolver: stub, Timeout: time.Second}))
	_, err = strictDialer.DialContext(context.Background(), "tcp", net.JoinHostPort("mixed.test", port))
	if err == nil {
		t.Fatal("mixed answer dial succeeded")
	}
	if accepts.Load() != before {
		t.Fatal("mixed-answer dial reached listener")
	}
}

func TestPinnedDialerRetriesOnlyValidatedCandidates(t *testing.T) {
	t.Parallel()
	_, accepts, port := countingListener(t)
	stub := &stubResolver{}
	// 127.0.0.2 has no listener and fails fast; retry must use the second validated candidate.
	stub.set("retry.test", "::1", "127.0.0.1")
	d := NewPinnedDialer(loopbackResolver(stub))
	d.Timeout = 300 * time.Millisecond
	conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("retry.test", port))
	if err != nil {
		t.Fatalf("retry across validated candidates failed: %v", err)
	}
	_ = conn.Close()
	waitForAccepts(t, accepts)
	if accepts.Load() == 0 {
		t.Fatal("retry did not connect to second validated candidate")
	}
}

func TestPinnedDialerTimeout(t *testing.T) {
	t.Parallel()
	stub := &stubResolver{delay: 200 * time.Millisecond}
	stub.set("slow.test", "127.0.0.1")
	r := NewResolver(ResolverConfig{Resolver: stub, Timeout: 20 * time.Millisecond, Policy: &AddressPolicy{AllowPrivate: true}})
	d := NewPinnedDialer(r)
	start := time.Now()
	_, err := d.DialContext(context.Background(), "tcp", "slow.test:443")
	var de *DialError
	if !errors.As(err, &de) || de.Reason != "dns_timeout" {
		t.Fatalf("got %v, want dns_timeout", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("dial timeout took %s", time.Since(start))
	}
}

func selfSignedCert(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: cert}, pool
}

func TestPinnedDialerPreservesTLSHostnameAndSNI(t *testing.T) {
	t.Parallel()
	cert, pool := selfSignedCert(t, "secure.fixture")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var gotSNI atomic.Value
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				gotSNI.Store(hello.ServerName)
				return nil, nil
			},
		},
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	stub := &stubResolver{}
	stub.set("secure.fixture", "127.0.0.1")
	d := NewPinnedDialer(loopbackResolver(stub))
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:     d.DialContext,
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
		Timeout: 2 * time.Second,
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	resp, err := client.Get("https://secure.fixture:" + port + "/")
	if err != nil {
		t.Fatalf("HTTPS request through pinned dialer failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	sni, _ := gotSNI.Load().(string)
	if sni != "secure.fixture" {
		t.Fatalf("SNI = %q, want secure.fixture (original hostname must be preserved)", sni)
	}
}
