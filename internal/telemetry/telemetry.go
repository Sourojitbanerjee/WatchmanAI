// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/decision"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/securefile"
)

// Options configures a Telemetry instance.
type Options struct {
	Registry             *Registry
	MetricsListen        string
	MetricsToken         string
	AllowRemote          bool
	AllowPlaintextRemote bool
	TLSCertFile          string
	TLSKeyFile           string
	TLSClientCAFile      string
	MaxConnections       int
	Exporters            []ExporterConfig
	QueueSize            int
	MaxRetries           int
	MinLevel             string
	Now                  func() time.Time
}

// Telemetry owns the metrics registry, exporter runners, and metrics listener.
type Telemetry struct {
	Registry *Registry
	runners  []*Runner

	listen    string
	token     string
	tlsConfig *tls.Config
	maxConns  int
	server    *http.Server
	listener  net.Listener
	serveDone chan struct{}

	mu      sync.Mutex
	started bool
	closed  bool
	now     func() time.Time
}

// New builds a telemetry instance and registers the metric families.
func New(opts Options) (*Telemetry, error) {
	reg := opts.Registry
	if reg == nil {
		reg = NewRegistry()
	}
	if err := registerStandardMetrics(reg); err != nil {
		return nil, err
	}
	maxConns := opts.MaxConnections
	if maxConns <= 0 {
		maxConns = defaultMetricsMaxConns
	}
	t := &Telemetry{
		Registry: reg,
		listen:   strings.TrimSpace(opts.MetricsListen),
		token:    strings.TrimSpace(opts.MetricsToken),
		maxConns: maxConns,
		now:      opts.Now,
	}
	if t.now == nil {
		t.now = time.Now
	}
	if t.listen != "" {
		tlsCfg, err := buildMetricsTLSConfig(opts.TLSCertFile, opts.TLSKeyFile, opts.TLSClientCAFile)
		if err != nil {
			return nil, err
		}
		t.tlsConfig = tlsCfg
		if err := validateMetricsBind(t.listen, t.token, opts.AllowRemote, opts.AllowPlaintextRemote, tlsCfg != nil); err != nil {
			return nil, err
		}
	}
	for _, cfg := range opts.Exporters {
		exp, err := NewExporter(cfg)
		if err != nil {
			return nil, err
		}
		runner, err := NewRunner(RunnerOptions{
			Exporter:       exp,
			Type:           cfg.Type,
			QueueSize:      opts.QueueSize,
			MaxRetries:     opts.MaxRetries,
			InitialBackoff: defaultExporterBackoff,
			MinLevel:       opts.MinLevel,
			Registry:       reg,
		})
		if err != nil {
			return nil, err
		}
		t.runners = append(t.runners, runner)
	}
	return t, nil
}

func validateMetricsBind(listen, token string, allowRemote, allowPlaintextRemote, hasTLS bool) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("telemetry: invalid metrics listen address %q: %v", listen, err)
	}
	if !isValidPort(port) {
		return fmt.Errorf("telemetry: invalid metrics listen port %q in %q", port, listen)
	}
	return validateTokenOrRemote(host, token, allowRemote, allowPlaintextRemote, hasTLS)
}

func validateTokenOrRemote(host, token string, allowRemote, allowPlaintextRemote, hasTLS bool) error {
	if isLoopbackHost(host) {
		return nil
	}
	if token == "" {
		return fmt.Errorf("telemetry: metrics_listen %q is not loopback and requires metrics_token_file", host)
	}
	if !allowRemote {
		return fmt.Errorf("telemetry: metrics_listen %q requires metrics_allow_remote: true for non-loopback binding", host)
	}
	if !hasTLS && !allowPlaintextRemote {
		return fmt.Errorf("telemetry: metrics_listen %q is not loopback and requires TLS (tls_cert_file/tls_key_file) or AllowPlaintextRemote", host)
	}
	return nil
}

func buildMetricsTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cf := strings.TrimSpace(certFile)
	kf := strings.TrimSpace(keyFile)
	caf := strings.TrimSpace(clientCAFile)
	if cf == "" && kf == "" {
		if caf != "" {
			return nil, errors.New("telemetry: TLSClientCAFile requires TLSCertFile and TLSKeyFile")
		}
		return nil, nil
	}
	if cf == "" || kf == "" {
		return nil, errors.New("telemetry: TLSCertFile and TLSKeyFile must both be provided")
	}
	cert, err := tls.LoadX509KeyPair(cf, kf)
	if err != nil {
		return nil, fmt.Errorf("telemetry: load TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if caf != "" {
		caPEM, err := securefile.Read(caf, securefile.Options{
			MaxBytes:      1024 * 1024,
			RejectSymlink: true,
		})
		if err != nil {
			return nil, fmt.Errorf("telemetry: read TLS client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("telemetry: failed to parse TLS client CA PEM")
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}

func isValidPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	if len(port) > 1 && port[0] == '0' {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 0 && n <= 65535
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackListen(listen string) bool {
	trimmed := strings.TrimSpace(listen)
	if trimmed == "" {
		return false
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil || !isValidPort(port) {
		return false
	}
	return isLoopbackHost(host)
}

func registerStandardMetrics(reg *Registry) error {
	defs := []struct {
		name   string
		help   string
		kind   string
		labels []string
	}{
		{"watchman_decisions_total", "Enforced decisions by verdict and transport.", "counter", []string{"verdict", "transport"}},
		{"watchman_blocks_total", "Blocked actions by transport.", "counter", []string{"transport"}},
		{"watchman_warnings_total", "Warned actions by transport.", "counter", []string{"transport"}},
		{"watchman_approvals_total", "Approval-related outcomes.", "counter", []string{"decision"}},
		{"watchman_containments_total", "Containment verdicts.", "counter", []string{"tier"}},
		{"watchman_kill_switch_activations_total", "Kill switch evaluations that denied an action.", "counter", []string{"scope"}},
		{"watchman_inspection_duration_seconds", "Enforcement evaluation latency in seconds.", "histogram", []string{"transport"}},
		{"watchman_evidence_records_total", "Evidence receipts recorded by verdict.", "counter", []string{"verdict"}},
		{"watchman_evidence_delivered_total", "Remote evidence deliveries by acknowledgement state.", "counter", []string{"sink", "ack"}},
		{"watchman_evidence_delivery_failures_total", "Remote evidence delivery failures by sink.", "counter", []string{"sink"}},
		{"watchman_evidence_queue_dropped_total", "Evidence records dropped because the queue was full.", "counter", []string{"sink"}},
		{"watchman_evidence_queue_depth", "Pending remote evidence records by sink.", "gauge", []string{"sink"}},
		{"watchman_active_sessions", "Active tracked sessions.", "gauge", nil},
		{"watchman_remote_sink_latency_seconds", "Remote evidence sink latency in seconds.", "histogram", []string{"sink"}},
		{"watchman_telemetry_exported_total", "Telemetry events exported.", "counter", []string{"exporter"}},
		{"watchman_telemetry_export_failures_total", "Telemetry export failures after retries.", "counter", []string{"exporter"}},
		{"watchman_telemetry_dropped_total", "Telemetry events dropped because the queue was full.", "counter", []string{"exporter"}},
		{"watchman_telemetry_queue_depth", "Queued telemetry events by exporter.", "gauge", []string{"exporter"}},
		{"watchman_resource_limit_hits_total", "Bounded resource limit triggers by transport and resource.", "counter", []string{"transport", "resource"}},
		{"watchman_policy_drift_alerts_total", "Policy or configuration drift alerts by component.", "counter", []string{"component"}},
	}
	for _, d := range defs {
		var err error
		switch d.kind {
		case "counter":
			err = reg.Counter(d.name, d.help, d.labels...)
		case "gauge":
			err = reg.Gauge(d.name, d.help, d.labels...)
		case "histogram":
			err = reg.Histogram(d.name, d.help, d.labels...)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Start launches exporter workers and the metrics listener.
func (t *Telemetry) Start() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.started || t.closed {
		return nil
	}
	for _, r := range t.runners {
		r.Start()
	}
	if t.listen != "" {
		ln, err := net.Listen("tcp", t.listen)
		if err != nil {
			return fmt.Errorf("telemetry: listen %q: %w", t.listen, err)
		}
		ln = newLimitListener(ln, t.maxConns)
		if t.tlsConfig != nil {
			ln = tls.NewListener(ln, t.tlsConfig)
		}
		t.listener = ln
		mux := http.NewServeMux()
		mux.HandleFunc("/metrics", t.handleMetrics)
		t.server = &http.Server{
			Handler:           mux,
			MaxHeaderBytes:    65536,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		serveDone := make(chan struct{})
		t.serveDone = serveDone
		srv := t.server
		go func() {
			defer close(serveDone)
			_ = srv.Serve(ln)
		}()
	}
	t.started = true
	return nil
}

// MetricsURL returns the bound metrics URL when a listener is active.
func (t *Telemetry) MetricsURL() string {
	if t == nil || t.listener == nil {
		return ""
	}
	scheme := "http"
	if t.tlsConfig != nil {
		scheme = "https"
	}
	return scheme + "://" + t.listener.Addr().String() + "/metrics"
}

func (t *Telemetry) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if t.listen != "" && !isLoopbackListen(t.listen) && t.token == "" {
		http.Error(w, "metrics endpoint disabled: non-loopback binding requires bearer token", http.StatusServiceUnavailable)
		return
	}
	if t.token != "" {
		got := extractBearerToken(r.Header.Get("Authorization"))
		if got == "" || !constantTimeTokenEqual(got, t.token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="watchman-metrics"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(t.Registry.Render()))
}

func extractBearerToken(header string) string {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

func constantTimeTokenEqual(got, want string) bool {
	gotDigest := sha256.Sum256([]byte(got))
	wantDigest := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotDigest[:], wantDigest[:]) == 1
}

// Emit sanitizes and fans out one event to every exporter runner.
func (t *Telemetry) Emit(ev Event) {
	if t == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = t.now().UTC().Format(time.RFC3339Nano)
	}
	ev = ev.Sanitize()
	for _, r := range t.runners {
		r.Emit(ev)
	}
}

// ObserveDecision records bounded metrics for one enforced decision.
func (t *Telemetry) ObserveDecision(d decision.Decision, elapsed time.Duration) {
	if t == nil {
		return
	}
	verdict := boundedVerdict(string(d.Verdict))
	transport := boundedTransport(d.Transport)
	t.Registry.Inc("watchman_decisions_total", verdict, transport)
	t.Registry.Observe("watchman_inspection_duration_seconds", elapsed.Seconds(), transport)
	switch d.Verdict {
	case decision.VerdictBlock:
		t.Registry.Inc("watchman_blocks_total", transport)
	case decision.VerdictWarn:
		t.Registry.Inc("watchman_warnings_total", transport)
	case decision.VerdictRequireApproval:
		t.Registry.Inc("watchman_approvals_total", "required")
	case decision.VerdictContain:
		t.Registry.Inc("watchman_containments_total", boundedTier(d.Metadata))
	case decision.VerdictKillSwitch:
		t.Registry.Inc("watchman_kill_switch_activations_total", boundedScope(d.Metadata))
	}
}

// RecordEvidence increments the evidence recording counter.
func (t *Telemetry) RecordEvidence(verdict string) {
	if t == nil {
		return
	}
	t.Registry.Inc("watchman_evidence_records_total", boundedVerdict(verdict))
}

// SetActiveSessions updates the active session gauge.
func (t *Telemetry) SetActiveSessions(n int) {
	if t == nil {
		return
	}
	t.Registry.Set("watchman_active_sessions", float64(n))
}

// IncEvidenceDelivered implements remote.Metrics.
func (t *Telemetry) IncEvidenceDelivered(sinkName string, verified bool) {
	ack := "unverified"
	if verified {
		ack = "verified"
	}
	t.Registry.Inc("watchman_evidence_delivered_total", boundedSink(sinkName), ack)
}

// IncEvidenceDeliveryFailure implements remote.Metrics.
func (t *Telemetry) IncEvidenceDeliveryFailure(sinkName string) {
	t.Registry.Inc("watchman_evidence_delivery_failures_total", boundedSink(sinkName))
}

// IncEvidenceQueueDrop implements remote.Metrics.
func (t *Telemetry) IncEvidenceQueueDrop(sinkName string) {
	t.Registry.Inc("watchman_evidence_queue_dropped_total", boundedSink(sinkName))
}

// SetEvidenceQueueDepth implements remote.Metrics.
func (t *Telemetry) SetEvidenceQueueDepth(sinkName string, depth int) {
	t.Registry.Set("watchman_evidence_queue_depth", float64(depth), boundedSink(sinkName))
}

// ObserveRemoteSinkLatency implements remote.Metrics.
func (t *Telemetry) ObserveRemoteSinkLatency(sinkName string, seconds float64) {
	t.Registry.Observe("watchman_remote_sink_latency_seconds", seconds, boundedSink(sinkName))
}

// IncResourceLimitHit records a bounded resource-limit trigger without exposing unbounded labels.
func (t *Telemetry) IncResourceLimitHit(transport, resource string) {
	if t == nil || t.Registry == nil {
		return
	}
	t.Registry.Inc("watchman_resource_limit_hits_total", boundedTransport(transport), boundedSink(resource))
}

// IncPolicyDriftAlert records a policy or configuration drift alert for a component.
func (t *Telemetry) IncPolicyDriftAlert(component string) {
	if t == nil || t.Registry == nil {
		return
	}
	t.Registry.Inc("watchman_policy_drift_alerts_total", boundedSink(component))
}

// Stats summarizes telemetry state for `watchman telemetry status`.
func (t *Telemetry) Stats() Stats {
	if t == nil {
		return Stats{}
	}
	t.mu.Lock()
	running := t.started && !t.closed
	t.mu.Unlock()
	out := Stats{MetricsListen: t.listen, MetricsRunning: running, ExporterCount: len(t.runners), SeriesCount: t.Registry.SeriesCount()}
	for _, r := range t.runners {
		out.Exporters = append(out.Exporters, r.Stats())
	}
	return out
}

// Stats is a telemetry status snapshot.
type Stats struct {
	MetricsListen  string          `json:"metrics_listen,omitempty"`
	MetricsRunning bool            `json:"metrics_running"`
	ExporterCount  int             `json:"exporter_count"`
	SeriesCount    int             `json:"series_count"`
	Exporters      []ExporterStats `json:"exporters,omitempty"`
}

// Close stops the metrics listener and drains exporters within ctx.
func (t *Telemetry) Close(ctx context.Context) error {
	if t == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	srv := t.server
	ln := t.listener
	serveDone := t.serveDone
	t.mu.Unlock()

	var errs []error
	if ln != nil {
		// Close the listener explicitly in case Close races ahead of Serve registering it.
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, fmt.Errorf("telemetry: metrics listener close: %w", err))
		}
	}
	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, fmt.Errorf("telemetry: metrics shutdown: %w", err))
		}
	}
	if serveDone != nil {
		select {
		case <-serveDone:
		case <-ctx.Done():
			errs = append(errs, fmt.Errorf("telemetry: metrics server exit: %w", ctx.Err()))
		}
	}
	for _, r := range t.runners {
		if err := r.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

var knownTransports = map[string]struct{}{
	"fetch": {}, "forward": {}, "connect": {}, "ws": {}, "websocket": {},
	"mcp_stdio": {}, "mcp_http": {}, "mcp_sse": {}, "mcp_ws": {}, "a2a": {},
	"subprocess": {}, "cli": {}, "api": {}, "internal": {},
}

func boundedTransport(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if _, ok := knownTransports[v]; ok {
		return v
	}
	return "other"
}

func boundedVerdict(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "ALLOW", "WARN", "BLOCK", "REQUIRE_APPROVAL", "CONTAIN", "KILL_SWITCH":
		return strings.ToUpper(strings.TrimSpace(v))
	default:
		return "UNKNOWN"
	}
}

func boundedTier(meta map[string]string) string {
	t := strings.ToLower(strings.TrimSpace(meta[decision.MetaContainment]))
	switch t {
	case "soft", "hard":
		return t
	default:
		return "runtime"
	}
}

func boundedScope(meta map[string]string) string {
	s := strings.ToLower(strings.TrimSpace(meta[decision.MetaKillSource]))
	switch s {
	case "config", "api", "signal", "sentinel", "global", "agent", "session":
		return s
	default:
		return "other"
	}
}

// boundedSink limits sink labels to the configured names (already bounded), and
// falls back to "other" for anything unexpected.
func boundedSink(name string) string {
	n := strings.TrimSpace(name)
	if n == "" || len(n) > 64 {
		return "other"
	}
	for _, r := range n {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !ok {
			return "other"
		}
	}
	return n
}

var _ = fmt.Sprintf
