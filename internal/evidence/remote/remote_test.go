// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/receipt"
)

func secureTempDir(t testing.TB) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod evidence: %v", err)
	}
	return dir
}

func testEntries(t testing.TB, n int) []flightrecorder.Entry {
	t.Helper()
	dir := secureTempDir(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := flightrecorder.Open(flightrecorder.Config{Dir: dir, SigningKey: priv, FsyncPolicy: flightrecorder.FsyncEveryEntry})
	if err != nil {
		t.Fatalf("open recorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	entries := make([]flightrecorder.Entry, 0, n)
	for i := 0; i < n; i++ {
		e, rerr := rec.RecordInput(context.Background(), receipt.BuildInput{
			Transport:          "mcp_stdio",
			ActionCategory:     receipt.CategoryMCPMediation,
			RequestedOperation: "tools/call",
			Verdict:            decision.VerdictAllow,
			Outcome:            receipt.OutcomeAllowed,
		})
		if rerr != nil {
			t.Fatalf("record: %v", rerr)
		}
		entries = append(entries, e)
	}
	return entries
}

func testEndpoint(t *testing.T, srv *httptest.Server, timeout time.Duration) *Endpoint {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	ep, err := NewEndpoint(EndpointConfig{
		URL:                  srv.URL,
		AllowPrivateNetworks: true,
		RootCAs:              pool,
		Timeout:              timeout,
	})
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	return ep
}

func writeAck(t *testing.T, w http.ResponseWriter, r *http.Request, rec sink.Record) {
	t.Helper()
	digest, err := rec.Digest()
	if err != nil {
		t.Errorf("digest: %v", err)
	}
	ack := sink.Ack{
		SchemaVersion:  sink.CurrentRecordSchemaVersion,
		IdempotencyKey: r.Header.Get("Idempotency-Key"),
		RecordDigest:   digest,
		Sequence:       rec.Sequence,
		AcceptedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ack)
}

func decodeRecord(t *testing.T, r *http.Request) sink.Record {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var rec sink.Record
	if err := json.Unmarshal(body, &rec); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	return rec
}

func newTestSink(t *testing.T, ep *Endpoint, token string, requireAck bool) *HTTPSink {
	t.Helper()
	s, err := NewHTTPSink(HTTPSinkConfig{
		Name:            "primary",
		Type:            TypeHTTPS,
		Endpoint:        ep,
		BearerToken:     token,
		RequireAck:      requireAck,
		MaxRequestBytes: 512 * 1024,
	})
	if err != nil {
		t.Fatalf("sink: %v", err)
	}
	return s
}

func waitFor(t *testing.T, timeout time.Duration, fn func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func TestDeliverSuccessRecordsVerifiedAck(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer secret-token" {
			t.Errorf("unexpected authorization header")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		rec := decodeRecord(t, r)
		writeAck(t, w, r, rec)
	}))
	defer srv.Close()

	s := newTestSink(t, testEndpoint(t, srv, 2*time.Second), "secret-token", true)
	entries := testEntries(t, 1)
	rec, err := sink.RecordFromEntry(entries[0])
	if err != nil {
		t.Fatal(err)
	}
	ack, err := s.Deliver(context.Background(), rec)
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if !ack.Verified {
		t.Fatal("acknowledgement must be verified")
	}
	if hits.Load() != 1 {
		t.Fatalf("want 1 request, got %d", hits.Load())
	}
}

func TestAuthenticationFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer correct" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeAck(t, w, r, decodeRecord(t, r))
	}))
	defer srv.Close()

	s := newTestSink(t, testEndpoint(t, srv, 2*time.Second), "wrong-token", true)
	rec, _ := sink.RecordFromEntry(testEntries(t, 1)[0])
	_, err := s.Deliver(context.Background(), rec)
	if err == nil {
		t.Fatal("authentication failure must surface as an error")
	}
	if strings.Contains(err.Error(), "wrong-token") || strings.Contains(err.Error(), "correct") {
		t.Fatalf("error leaked credentials: %v", err)
	}
}

func TestTLSVerificationFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeAck(t, w, r, decodeRecord(t, r))
	}))
	defer srv.Close()

	// No RootCAs: the self-signed httptest certificate must fail verification.
	ep, err := NewEndpoint(EndpointConfig{URL: srv.URL, AllowPrivateNetworks: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	s := newTestSink(t, ep, "token", true)
	rec, _ := sink.RecordFromEntry(testEntries(t, 1)[0])
	if _, err := s.Deliver(context.Background(), rec); err == nil {
		t.Fatal("TLS verification failure must surface as an error")
	}
}

func TestInsecureHTTPRejectedByDefault(t *testing.T) {
	if _, err := NewEndpoint(EndpointConfig{URL: "http://evidence.example/v1"}); err == nil {
		t.Fatal("plain HTTP endpoint accepted without explicit opt-in")
	}
	if _, err := NewEndpoint(EndpointConfig{URL: "http://evidence.example/v1", AllowInsecureHTTP: true}); err != nil {
		t.Fatalf("explicit insecure opt-in rejected: %v", err)
	}
	if _, err := NewEndpoint(EndpointConfig{URL: "https://user:pass@evidence.example/v1"}); err == nil {
		t.Fatal("embedded credentials accepted")
	}
}

func TestSSRFGuardBlocksMetadataAndLoopbackByDefault(t *testing.T) {
	ep, err := NewEndpoint(EndpointConfig{URL: "https://169.254.169.254/latest"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ep.checkAddress([]byte{169, 254, 169, 254}); err == nil {
		t.Fatal("metadata address accepted")
	}
	if err := ep.checkAddress([]byte{127, 0, 0, 1}); err == nil {
		t.Fatal("loopback address accepted by default")
	}
	private := []byte{10, 0, 0, 1}
	if err := ep.checkAddress(private); err == nil {
		t.Fatal("private address accepted by default")
	}
	open, err := NewEndpoint(EndpointConfig{URL: "https://evidence.internal/v1", AllowPrivateNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := open.checkAddress(private); err != nil {
		t.Fatalf("private address rejected after explicit opt-in: %v", err)
	}
}

func TestTimeout(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		writeAck(t, w, r, decodeRecord(t, r))
	}))
	defer srv.Close()

	s := newTestSink(t, testEndpoint(t, srv, 60*time.Millisecond), "token", true)
	rec, _ := sink.RecordFromEntry(testEntries(t, 1)[0])
	start := time.Now()
	_, err := s.Deliver(context.Background(), rec)
	if err == nil {
		t.Fatal("timeout must surface as an error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout was not enforced")
	}
}

func TestMalformedRemoteResponses(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"empty": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		},
		"text": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		},
		"unknown_field": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"schema_version":1,"idempotency_key":"a","record_digest":"sha256:00","sequence":1,"accepted_at":"2026-01-01T00:00:00Z","extra":1}`))
		},
		"wrong_digest": func(w http.ResponseWriter, r *http.Request) {
			rec := decodeRecord(t, r)
			_ = rec
			_, _ = w.Write([]byte(`{"schema_version":1,"idempotency_key":"` + r.Header.Get("Idempotency-Key") + `","record_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","sequence":1,"accepted_at":"2026-01-01T00:00:00Z"}`))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(h)
			defer srv.Close()
			s := newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)
			rec, _ := sink.RecordFromEntry(testEntries(t, 1)[0])
			_, err := s.Deliver(context.Background(), rec)
			if !errors.Is(err, sink.ErrMalformedAck) {
				t.Fatalf("want ErrMalformedAck, got %v", err)
			}
		})
	}
}

func TestRedirectToUntrustedHostRejected(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/collect", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	s := newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)
	rec, _ := sink.RecordFromEntry(testEntries(t, 1)[0])
	_, err := s.Deliver(context.Background(), rec)
	if err == nil {
		t.Fatal("cross-origin redirect must be refused")
	}
	if !strings.Contains(err.Error(), "redirect") && !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("unexpected redirect error: %v", err)
	}
}

func TestRetryExhaustionMarksFailed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	f, err := NewForwarder(Config{
		Dir:            dir,
		Policy:         PolicyBestEffort,
		MaxAttempts:    3,
		InitialBackoff: 10 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
		RequestTimeout: time.Second,
		TickInterval:   5 * time.Millisecond,
		Sinks:          []sink.Sink{newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close(context.Background()) }()

	if err := f.SubmitEntry(context.Background(), testEntries(t, 1)[0]); err != nil {
		t.Fatal(err)
	}
	ok := waitFor(t, 3*time.Second, func() bool {
		stats, serr := f.Stats()
		return serr == nil && len(stats) == 1 && stats[0].Failed == 1
	})
	if !ok {
		stats, _ := f.Stats()
		t.Fatalf("delivery never failed after retries: %+v", stats)
	}
	if hits.Load() < 2 {
		t.Fatalf("expected retries, got %d attempt(s)", hits.Load())
	}
}

func TestQueueExhaustion(t *testing.T) {
	q, err := NewQueue(t.TempDir(), "primary", 1)
	if err != nil {
		t.Fatal(err)
	}
	entries := testEntries(t, 2)
	first, _ := sink.RecordFromEntry(entries[0])
	second, _ := sink.RecordFromEntry(entries[1])
	if _, err := q.Enqueue(first); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(second); !errors.Is(err, sink.ErrQueueFull) {
		t.Fatalf("want ErrQueueFull, got %v", err)
	}
	if _, err := q.Enqueue(first); err != nil {
		t.Fatalf("duplicate enqueue must be idempotent: %v", err)
	}
	pending, _ := q.Pending()
	if len(pending) != 1 {
		t.Fatalf("want 1 pending, got %d", len(pending))
	}
}

func TestQueueIgnoresActiveAtomicWriteScratchButRejectsOtherFiles(t *testing.T) {
	base := t.TempDir()
	q, err := NewQueue(base, "primary", 10)
	if err != nil {
		t.Fatal(err)
	}
	entry := testEntries(t, 1)[0]
	rec, err := sink.RecordFromEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(rec); err != nil {
		t.Fatal(err)
	}
	pendingDir := filepath.Join(q.Root(), statePending)
	tmp := filepath.Join(pendingDir, ".tmp-watchman-123456")
	if err := os.WriteFile(tmp, []byte("half-written"), 0o600); err != nil {
		t.Fatal(err)
	}
	stats, err := q.Stats()
	if err != nil {
		t.Fatalf("Stats failed while atomic temp file exists: %v", err)
	}
	if stats.Pending != 1 || stats.Delivered != 0 || stats.Failed != 0 {
		t.Fatalf("unexpected stats with atomic temp file: %+v", stats)
	}
	peek, err := PeekQueue(base, "primary", 10)
	if err != nil {
		t.Fatalf("PeekQueue failed while atomic temp file exists: %v", err)
	}
	if peek.Pending != 1 {
		t.Fatalf("unexpected peeked pending count: %+v", peek)
	}
	if err := os.WriteFile(filepath.Join(pendingDir, "unexpected.txt"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Stats(); !errors.Is(err, ErrCorruptQueue) {
		t.Fatalf("want ErrCorruptQueue for unexpected file, got %v", err)
	}
	if _, err := PeekQueue(base, "primary", 10); !errors.Is(err, ErrCorruptQueue) {
		t.Fatalf("want ErrCorruptQueue from PeekQueue for unexpected file, got %v", err)
	}
}

func TestRestartWithPendingEvents(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeAck(t, w, r, decodeRecord(t, r))
	}))
	defer srv.Close()

	dir := t.TempDir()
	entry := testEntries(t, 1)[0]

	// First instance never delivers: the tick is far in the future.
	first, err := NewForwarder(Config{
		Dir:          dir,
		Policy:       PolicyBestEffort,
		MaxAttempts:  2,
		TickInterval: time.Hour,
		Sinks:        []sink.Sink{newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.SubmitEntry(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewForwarder(Config{
		Dir:          dir,
		Policy:       PolicyBestEffort,
		MaxAttempts:  3,
		TickInterval: 5 * time.Millisecond,
		Sinks:        []sink.Sink{newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restarted.Close(context.Background()) }()
	ok := waitFor(t, 3*time.Second, func() bool {
		stats, serr := restarted.Stats()
		return serr == nil && len(stats) == 1 && stats[0].Delivered == 1
	})
	if !ok {
		t.Fatalf("pending record was not delivered after restart")
	}
}

func TestConcurrentDelivery(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeAck(t, w, r, decodeRecord(t, r))
	}))
	defer srv.Close()

	dir := t.TempDir()
	f, err := NewForwarder(Config{
		Dir:          dir,
		Policy:       PolicyBestEffort,
		MaxAttempts:  3,
		TickInterval: 5 * time.Millisecond,
		Sinks:        []sink.Sink{newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close(context.Background()) }()

	entries := testEntries(t, 10)
	var wg sync.WaitGroup
	for _, e := range entries {
		wg.Add(1)
		go func(e flightrecorder.Entry) {
			defer wg.Done()
			if serr := f.SubmitEntry(context.Background(), e); serr != nil {
				t.Errorf("submit: %v", serr)
			}
		}(e)
	}
	wg.Wait()
	ok := waitFor(t, 5*time.Second, func() bool {
		stats, serr := f.Stats()
		return serr == nil && len(stats) == 1 && stats[0].Delivered == len(entries)
	})
	if !ok {
		stats, _ := f.Stats()
		t.Fatalf("concurrent delivery incomplete: %+v", stats)
	}
	if hits.Load() != int32(len(entries)) {
		t.Fatalf("want %d deliveries, got %d", len(entries), hits.Load())
	}
}

type blockingSink struct {
	name string
	ch   chan struct{}
}

func (b *blockingSink) Name() string { return b.name }
func (b *blockingSink) Deliver(_ context.Context, _ sink.Record) (sink.Ack, error) {
	<-b.ch
	return sink.Ack{}, errors.New("released")
}
func (b *blockingSink) Close() error { return nil }

func TestShutdownDuringActiveDeliveryKeepsPending(t *testing.T) {
	dir := t.TempDir()
	bs := &blockingSink{name: "primary", ch: make(chan struct{})}
	f, err := NewForwarder(Config{
		Dir:            dir,
		Policy:         PolicyBestEffort,
		MaxAttempts:    2,
		InitialBackoff: 10 * time.Millisecond,
		RequestTimeout: 30 * time.Second,
		TickInterval:   5 * time.Millisecond,
		Sinks:          []sink.Sink{bs},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SubmitEntry(context.Background(), testEntries(t, 1)[0]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if err := f.Close(ctx); err == nil {
		t.Fatal("shutdown during an in-flight delivery must report an incomplete drain")
	}
	close(bs.ch)
	time.Sleep(100 * time.Millisecond)

	q, err := NewQueue(dir, "primary", 10)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := q.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending record was lost during shutdown: %d", len(pending))
	}
}

func TestShutdownDrainsPendingQueueWithinDeadline(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeAck(t, w, r, decodeRecord(t, r))
	}))
	defer srv.Close()

	dir := t.TempDir()
	f, err := NewForwarder(Config{
		Dir:            dir,
		Policy:         PolicyBestEffort,
		MaxAttempts:    3,
		InitialBackoff: 5 * time.Millisecond,
		RequestTimeout: time.Second,
		TickInterval:   time.Hour,
		Sinks:          []sink.Sink{newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := sink.RecordFromEntry(testEntries(t, 1)[0])
	if err != nil {
		t.Fatal(err)
	}
	// Enqueue directly without waking the worker, so the record is still
	// pending when Close starts.
	if _, err := f.runners[0].q.Enqueue(rec); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.Close(ctx); err != nil {
		t.Fatalf("Close must drain the pending queue within the deadline: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("want 1 delivery during drain, got %d", hits.Load())
	}
	q, err := NewQueue(dir, "primary", 10)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := q.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending queue was not drained: %d records left", len(pending))
	}
	delivered, err := q.Delivered(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(delivered) != 1 {
		t.Fatalf("want 1 delivered record, got %d", len(delivered))
	}
}

func TestFailClosedReportsDeliveryFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	f, err := NewForwarder(Config{
		Dir:            t.TempDir(),
		Policy:         PolicyFailClosed,
		MaxAttempts:    2,
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     10 * time.Millisecond,
		RequestTimeout: time.Second,
		TickInterval:   time.Hour,
		Sinks:          []sink.Sink{newTestSink(t, testEndpoint(t, srv, time.Second), "token", true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close(context.Background()) }()
	err = f.SubmitEntry(context.Background(), testEntries(t, 1)[0])
	if !errors.Is(err, ErrDeliveryFailed) {
		t.Fatalf("want ErrDeliveryFailed, got %v", err)
	}
	stats, _ := f.Stats()
	if len(stats) != 1 || stats[0].Failed != 1 {
		t.Fatalf("failed delivery was not recorded: %+v", stats)
	}
	q, qerr := NewQueue(f.QueueDir(), "primary", 10)
	if qerr != nil {
		t.Fatal(qerr)
	}
	pending, perr := q.Pending()
	if perr != nil {
		t.Fatal(perr)
	}
	if len(pending) != 0 {
		t.Fatalf("fail_closed delivery must not create pending items that workers can race: %d", len(pending))
	}
}

func TestSigV4RequestIsSigned(t *testing.T) {
	var mu sync.Mutex
	var authHeader, payloadHeader string
	var bodyHash string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		mu.Lock()
		authHeader = r.Header.Get("Authorization")
		payloadHeader = r.Header.Get("x-amz-content-sha256")
		bodyHash = hex.EncodeToString(sum[:])
		mu.Unlock()
		var rec sink.Record
		if err := json.Unmarshal(body, &rec); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeAck(t, w, r, rec)
	}))
	defer srv.Close()

	aws := &AWSConfig{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", Region: "us-east-1"}
	ep, err := NewEndpoint(EndpointConfig{
		URL:                  srv.URL + "/bucket",
		AllowPrivateNetworks: true,
		RootCAs:              poolFor(t, srv),
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewHTTPSink(HTTPSinkConfig{Name: "objects", Type: TypeObjectStore, Endpoint: ep, AWS: aws, MaxRequestBytes: 512 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := sink.RecordFromEntry(testEntries(t, 1)[0])
	if _, err := s.Deliver(context.Background(), rec); err != nil {
		t.Fatalf("object store deliver: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.HasPrefix(authHeader, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/") {
		t.Fatalf("missing SigV4 authorization: %q", authHeader)
	}
	if !strings.Contains(authHeader, "SignedHeaders=host;x-amz-content-sha256;x-amz-date") {
		t.Fatalf("unexpected signed headers: %q", authHeader)
	}
	if payloadHeader != bodyHash {
		t.Fatalf("x-amz-content-sha256 does not match body")
	}
}

func poolFor(t *testing.T, srv *httptest.Server) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return pool
}

func TestRecordTooLarge(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeAck(t, w, r, decodeRecord(t, r))
	}))
	defer srv.Close()

	s, err := NewHTTPSink(HTTPSinkConfig{
		Name:            "primary",
		Type:            TypeHTTPS,
		Endpoint:        testEndpoint(t, srv, time.Second),
		BearerToken:     "token",
		RequireAck:      true,
		MaxRequestBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := sink.RecordFromEntry(testEntries(t, 1)[0])
	if _, err := s.Deliver(context.Background(), rec); !errors.Is(err, sink.ErrRecordTooLarge) {
		t.Fatalf("want ErrRecordTooLarge, got %v", err)
	}
}

func TestWebhookWithoutAckIsNotProof(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	ep := testEndpoint(t, srv, time.Second)
	s, err := NewHTTPSink(HTTPSinkConfig{Name: "hook", Type: TypeWebhook, Endpoint: ep, BearerToken: "token", RequireAck: false})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := sink.RecordFromEntry(testEntries(t, 1)[0])
	ack, err := s.Deliver(context.Background(), rec)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Verified {
		t.Fatal("a bare 2xx response must not be reported as verified")
	}
}
