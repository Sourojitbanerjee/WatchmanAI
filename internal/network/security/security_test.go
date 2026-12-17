// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

// Package security contains deterministic red-team and integration tests for
// Watchman's DNS and network security boundary. All resolvers and servers are
// local; no test depends on public DNS or external infrastructure.
package security_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/audit"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/blockreason"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/config"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/network"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/proxy"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/scanner"
)

// seqResolver is a deterministic injected resolver with per-host answer
// sequences. The last entry repeats once the sequence is exhausted.
type seqResolver struct {
	mu      sync.Mutex
	seq     map[string][][]string
	calls   map[string]int
	perHost chan struct{}
}

func newSeqResolver(seq map[string][][]string) *seqResolver {
	return &seqResolver{seq: seq, calls: map[string]int{}}
}

func (r *seqResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.perHost != nil {
		r.perHost <- struct{}{}
	}
	answers, ok := r.seq[host]
	if !ok || len(answers) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	idx := r.calls[host]
	r.calls[host]++
	if idx >= len(answers) {
		idx = len(answers) - 1
	}
	out := make([]string, len(answers[idx]))
	copy(out, answers[idx])
	return out, nil
}

func (r *seqResolver) callCount(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

func newTestProxy(t *testing.T, resolver scanner.Resolver, modify func(*config.Config)) (*proxy.Proxy, *httptest.Server) {
	t.Helper()
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = config.ActionBlock
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	if modify != nil {
		modify(cfg)
	}
	sc, err := scanner.NewWithOptions(cfg, scanner.Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("scanner: %v", err)
	}
	t.Cleanup(sc.Close)
	al, err := audit.New(audit.Options{Format: "json", Stream: io.Discard})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	p, err := proxy.New(cfg, sc, al)
	if err != nil {
		t.Fatalf("proxy: %v", err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, srv
}

func fetchStatus(t *testing.T, proxyURL, target string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(proxyURL + "/fetch?url=" + url.QueryEscape(target))
	if err != nil {
		t.Fatalf("fetch %s: %v", target, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(raw)
}

// ---------- Deterministic local DNS-over-UDP server ----------

type localDNS struct {
	pc      net.PacketConn
	mu      sync.Mutex
	a       map[string][]netip.Addr
	aaaa    map[string][]netip.Addr
	ttl     uint32
	queries atomic.Int32
}

func newLocalDNS(t *testing.T) *localDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	d := &localDNS{pc: pc, a: map[string][]netip.Addr{}, aaaa: map[string][]netip.Addr{}, ttl: 60}
	t.Cleanup(func() { _ = pc.Close() })
	go d.serve()
	return d
}

func (d *localDNS) set(host string, v4, v6 []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.a[host] = parseAddrs(v4)
	d.aaaa[host] = parseAddrs(v6)
}

func parseAddrs(raw []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		if addr, err := netip.ParseAddr(s); err == nil {
			out = append(out, addr)
		}
	}
	return out
}

func (d *localDNS) serve() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := d.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		d.queries.Add(1)
		reply := d.buildReply(buf[:n])
		if reply != nil {
			_, _ = d.pc.WriteTo(reply, addr)
		}
	}
}

func (d *localDNS) buildReply(query []byte) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil || hdr.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	host := q.Name.String()
	host = host[:len(host)-1] // strip trailing root dot
	d.mu.Lock()
	var v4, v6 []netip.Addr
	var ttl uint32
	if q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA {
		v4 = append(v4, d.a[host]...)
		v6 = append(v6, d.aaaa[host]...)
		ttl = d.ttl
	}
	d.mu.Unlock()

	resp := dnsmessage.Header{ID: hdr.ID, Response: true, Authoritative: true, RecursionAvailable: true}
	if len(v4) == 0 && len(v6) == 0 {
		resp.RCode = dnsmessage.RCodeNameError
	}
	msg := dnsmessage.Message{Header: resp, Questions: []dnsmessage.Question{q}}
	if q.Type == dnsmessage.TypeA {
		for _, a := range v4 {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.AResource{A: a.As4()},
			})
		}
	}
	if q.Type == dnsmessage.TypeAAAA {
		for _, a := range v6 {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.AAAAResource{AAAA: a.As16()},
			})
		}
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil
	}
	return packed
}

func TestLocalDNSServerWireAnswersAndRebinding(t *testing.T) {
	t.Parallel()
	dnsSrv := newLocalDNS(t)
	dnsSrv.set("wire.fixture", []string{"127.0.0.1"}, []string{"::1"})
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "udp", dnsSrv.pc.LocalAddr().String())
		},
	}
	r := network.NewResolver(network.ResolverConfig{
		Resolver: resolver,
		Timeout:  time.Second,
		Policy:   &network.AddressPolicy{AllowPrivate: true},
	})
	res, err := r.Resolve(context.Background(), "wire.fixture")
	if err != nil {
		t.Fatalf("wire resolution failed: %v", err)
	}
	if len(res.Addrs) < 2 {
		t.Fatalf("expected A and AAAA answers, got %+v", res.Addrs)
	}
	if dnsSrv.queries.Load() == 0 {
		t.Fatal("local DNS server was not queried")
	}

	// Rebind server record to metadata; next resolution must be blocked.
	dnsSrv.set("wire.fixture", []string{"169.254.169.254"}, nil)
	if _, err := r.Resolve(context.Background(), "wire.fixture"); err == nil {
		t.Fatal("rebound metadata DNS answer accepted")
	}
	// The server still answers unknown names with NXDOMAIN, which must fail closed.
	if _, err := r.Resolve(context.Background(), "missing.fixture"); err == nil {
		t.Fatal("NXDOMAIN accepted")
	}
}

// ---------- Test group A / D: DNS rebinding and connection pinning ----------

func TestProxyFetchPinsValidatedIPAndIgnoresDNSRebind(t *testing.T) {
	t.Parallel()
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		_, _ = w.Write([]byte("fixture-ok"))
	}))
	defer upstream.Close()
	_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())

	// First answer at scan time is the allowed fixture address; every later
	// answer is the cloud metadata address. The pinned dialer must use only
	// the scan-time validated address and must not perform a second lookup.
	resolver := newSeqResolver(map[string][][]string{
		"rebind.fixture": {{"127.0.0.1"}, {"169.254.169.254"}},
	})
	_, proxySrv := newTestProxy(t, resolver, func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"rebind.fixture"}
	})

	resp, body := fetchStatus(t, proxySrv.URL, "http://rebind.fixture:"+port+"/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "fixture-ok") {
		t.Fatalf("pinned fetch failed: status=%d body=%q", resp.StatusCode, body)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", upstreamHits.Load())
	}
	if got := resolver.callCount("rebind.fixture"); got != 1 {
		t.Fatalf("resolver called %d times, want exactly 1 scan-time lookup (dial must be pinned)", got)
	}

	// Without a scan snapshot the dial-time fallback must resolve again,
	// observe the rebound metadata answer, and fail closed.
	p, _ := newTestProxy(t, resolver, func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"rebind.fixture"}
	})
	before := upstreamHits.Load()
	_, err := proxy.SafeDialContext(p.Scanner, time.Second, nil)(context.Background(), "tcp", "rebind.fixture:"+port)
	var dbe *proxy.DialBlockError
	if !errors.As(err, &dbe) || dbe.Reason != blockreason.SSRFMetadata {
		t.Fatalf("unpinned fallback dial error = %v, want SSRFMetadata", err)
	}
	if upstreamHits.Load() != before {
		t.Fatal("rebound metadata fallback dial reached local upstream")
	}
}

func TestProxyFetchBlocksMixedDNSAnswers(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	resolver := newSeqResolver(map[string][][]string{
		"mixed.fixture": {{"93.184.216.34", "127.0.0.1"}},
	})
	_, proxySrv := newTestProxy(t, resolver, nil)
	resp, _ := fetchStatus(t, proxySrv.URL, "http://mixed.fixture:"+port+"/")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("mixed DNS answers status = %d, want 403", resp.StatusCode)
	}
	if resp.Header.Get(blockreason.HeaderReason) != string(blockreason.SSRFPrivateIP) {
		t.Fatalf("reason = %q", resp.Header.Get(blockreason.HeaderReason))
	}
	if hits.Load() != 0 {
		t.Fatal("mixed public+private answers reached local listener")
	}
}

// ---------- Test group C / E: SSRF and redirect security ----------

func TestProxyFetchDirectAndEncodedSSRFNeverReachLocalService(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	_, proxySrv := newTestProxy(t, newSeqResolver(nil), nil)
	targets := []string{
		"http://127.0.0.1:" + port + "/",
		"http://2130706433:" + port + "/",
		"http://0x7f000001:" + port + "/",
		"http://0177.0.0.1:" + port + "/",
		"http://[::1]:" + port + "/",
		"http://[::ffff:127.0.0.1]:" + port + "/",
		"http://169.254.169.254/latest/meta-data/",
		"http://168.63.129.16/",
		"http://100.100.100.200/",
		"http://[fd00:ec2::254]/",
		"http://[64:ff9b::169.254.169.254]/",
		"http://[2002:a9fe:a9fe::1]/",
	}
	for _, target := range targets {
		resp, _ := fetchStatus(t, proxySrv.URL, target)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("SSRF target %s status=%d, want 403", target, resp.StatusCode)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("SSRF targets reached local listener %d time(s)", hits.Load())
	}
}

func TestProxyFetchRedirectToPrivateAndMetadataBlocked(t *testing.T) {
	t.Parallel()
	var secretHits atomic.Int32
	secret := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secretHits.Add(1)
		_, _ = w.Write([]byte("secret"))
	}))
	defer secret.Close()
	_, secretPort, _ := net.SplitHostPort(secret.Listener.Addr().String())

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/loopback":
			http.Redirect(w, r, "http://127.0.0.1:"+secretPort+"/secret", http.StatusFound)
		case "/metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/linklocal":
			http.Redirect(w, r, "http://[fe80::1]/", http.StatusFound)
		case "/v6":
			http.Redirect(w, r, "http://[::ffff:127.0.0.1]:"+secretPort+"/secret", http.StatusFound)
		case "/userinfo":
			http.Redirect(w, r, "http://user:pass@127.0.0.1:"+secretPort+"/secret", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	defer redirector.Close()
	_, redirPort, _ := net.SplitHostPort(redirector.Listener.Addr().String())

	_, proxySrv := newTestProxy(t, newSeqResolver(nil), func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"redirect.fixture"}
		cfg.DNS.HostOverrides = map[string][]string{"redirect.fixture": {"127.0.0.1"}}
	})
	for _, path := range []string{"loopback", "metadata", "linklocal", "v6", "userinfo", "loop"} {
		resp, _ := fetchStatus(t, proxySrv.URL, "http://redirect.fixture:"+redirPort+"/"+path)
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("redirect /%s was allowed with status 200", path)
		}
	}
	if secretHits.Load() != 0 {
		t.Fatalf("redirected request reached private secret server %d time(s)", secretHits.Load())
	}
}

func TestProxyFetchRedirectStripsCredentialsAcrossOrigins(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var gotAuth, gotCookie string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		mu.Unlock()
		_, _ = w.Write([]byte("other-ok"))
	}))
	defer other.Close()
	_, otherPort, _ := net.SplitHostPort(other.Listener.Addr().String())

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://other.fixture:"+otherPort+"/", http.StatusFound)
	}))
	defer redirector.Close()
	_, redirPort, _ := net.SplitHostPort(redirector.Listener.Addr().String())

	_, proxySrv := newTestProxy(t, newSeqResolver(nil), func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"origin.fixture", "other.fixture"}
		cfg.DNS.HostOverrides = map[string][]string{
			"origin.fixture": {"127.0.0.1"},
			"other.fixture":  {"127.0.0.1"},
		}
	})
	req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/fetch?url=http://origin.fixture:"+redirPort+"/", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Cookie", "session=secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("fetch with redirect: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redirect status = %d, want 200", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "" || gotCookie != "" {
		t.Fatalf("credentials crossed origins: Authorization=%q Cookie=%q", gotAuth, gotCookie)
	}
}

func TestProxyFetchDNSChangeDuringRedirectChainStillPins(t *testing.T) {
	t.Parallel()
	var finalHits atomic.Int32
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		finalHits.Add(1)
		_, _ = w.Write([]byte("final-ok"))
	}))
	defer final.Close()
	_, finalPort, _ := net.SplitHostPort(final.Listener.Addr().String())

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://hop2.fixture:"+finalPort+"/", http.StatusFound)
	}))
	defer redirector.Close()
	_, redirPort, _ := net.SplitHostPort(redirector.Listener.Addr().String())

	resolver := newSeqResolver(map[string][][]string{
		"hop1.fixture": {{"127.0.0.1"}},
		// hop2 changes answer after the scan-time lookup.
		"hop2.fixture": {{"127.0.0.1"}, {"169.254.169.254"}},
	})
	_, proxySrv := newTestProxy(t, resolver, func(cfg *config.Config) {
		cfg.TrustedDomains = []string{"hop1.fixture", "hop2.fixture"}
	})
	resp, body := fetchStatus(t, proxySrv.URL, "http://hop1.fixture:"+redirPort+"/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "final-ok") {
		t.Fatalf("redirect chain failed: status=%d body=%q", resp.StatusCode, body)
	}
	if finalHits.Load() != 1 {
		t.Fatalf("final server hits = %d, want 1", finalHits.Load())
	}
	if got := resolver.callCount("hop2.fixture"); got != 1 {
		t.Fatalf("hop2 resolver calls = %d, want 1 scan-time lookup", got)
	}
}

// ---------- Test group E: concurrency and resource bounds ----------

func TestConcurrentResolveAndDialPolicy(t *testing.T) {
	t.Parallel()
	stub := newSeqResolver(map[string][][]string{
		"ok.fixture":   {{"93.184.216.34"}},
		"priv.fixture": {{"10.0.0.1"}},
		"meta.fixture": {{"169.254.169.254"}},
	})
	r := network.NewResolver(network.ResolverConfig{Resolver: stub, Timeout: time.Second, MaxAddrs: 8})
	var wg sync.WaitGroup
	errs := make(chan error, 300)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := r.Resolve(context.Background(), "ok.fixture"); err != nil {
				errs <- err
			}
			if _, err := r.Resolve(context.Background(), "priv.fixture"); err == nil {
				errs <- errors.New("private resolved")
			}
			if _, err := r.Resolve(context.Background(), "meta.fixture"); err == nil {
				errs <- errors.New("metadata resolved")
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent resolution security/integrity failure: %v", err)
		}
	}
}

func TestLocalServiceNeverReachedByBlockedPinnedDial(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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
	d := network.NewPinnedDialer(network.NewResolver(network.ResolverConfig{
		Resolver: newSeqResolver(map[string][][]string{"local.fixture": {{"127.0.0.1"}}}),
		Timeout:  time.Second,
	}))
	_, err = d.DialContext(context.Background(), "tcp", "local.fixture:"+port)
	var de *network.DialError
	if !errors.As(err, &de) || de.Reason != "ssrf_private" {
		t.Fatalf("dial error = %v, want ssrf_private", err)
	}
	if accepts.Load() != 0 {
		t.Fatal("blocked dial reached local listener")
	}
}
