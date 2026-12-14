// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/Sourojitbanerjee/WatchmanAI/internal/evidence/sink"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/flightrecorder"
	"github.com/Sourojitbanerjee/WatchmanAI/internal/redact"
)

const (
	defaultMaxAttempts        = 8
	defaultInitialBackoff     = 250 * time.Millisecond
	defaultMaxBackoff         = 30 * time.Second
	defaultDrainTimeout       = 10 * time.Second
	defaultTickInterval       = 200 * time.Millisecond
	defaultCheckpointInterval = 1000
	defaultMaxQueueDepth      = 10000
)

// Delivery policy aliases re-exported for callers that only import remote.
const (
	PolicyBestEffort = sink.PolicyBestEffort
	PolicyFailClosed = sink.PolicyFailClosed
)

// Delivery and configuration errors.
var (
	// ErrDeliveryFailed reports a sink that did not accept a record.
	ErrDeliveryFailed = errors.New("evidence forwarder: delivery failed")
	// ErrNoSinks reports a forwarder constructed without destinations.
	ErrNoSinks = errors.New("evidence forwarder: no sinks configured")
)

// Metrics receives bounded-cardinality delivery counters. It is optional.
type Metrics interface {
	IncEvidenceDelivered(sinkName string, verified bool)
	IncEvidenceDeliveryFailure(sinkName string)
	IncEvidenceQueueDrop(sinkName string)
	SetEvidenceQueueDepth(sinkName string, depth int)
	ObserveRemoteSinkLatency(sinkName string, seconds float64)
}

// Config configures an asynchronous or fail-closed evidence forwarder.
type Config struct {
	Dir                string
	Policy             string
	MaxQueueDepth      int
	MaxAttempts        int
	InitialBackoff     time.Duration
	MaxBackoff         time.Duration
	RequestTimeout     time.Duration
	DrainTimeout       time.Duration
	TickInterval       time.Duration
	PublishCheckpoints bool
	CheckpointInterval int
	Sinks              []sink.Sink
	Metrics            Metrics
	Now                func() time.Time
	Jitter             func() float64
}

type sinkRunner struct {
	sink sink.Sink
	q    *Queue
	wake chan struct{}

	mu        sync.Mutex
	lastError string
	lastErrAt time.Time
}

// Forwarder delivers flight-recorder entries to configured sinks.
type Forwarder struct {
	cfg      Config
	policy   string
	runners  []*sinkRunner
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	closeOne sync.Once
	mu       sync.Mutex
	closed   bool
}

// NewForwarder validates cfg, opens persistent queues, and starts delivery workers.
func NewForwarder(cfg Config) (*Forwarder, error) {
	if err := sink.ValidatePolicy(cfg.Policy); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, fmt.Errorf("evidence forwarder: queue directory is required")
	}
	if len(cfg.Sinks) == 0 {
		return nil, ErrNoSinks
	}
	applyForwarderDefaults(&cfg)

	seen := map[string]struct{}{}
	f := &Forwarder{cfg: cfg, policy: strings.ToLower(strings.TrimSpace(cfg.Policy))}
	ctx, cancel := context.WithCancel(context.Background())
	f.ctx = ctx
	f.cancel = cancel

	for _, s := range cfg.Sinks {
		if s == nil {
			cancel()
			return nil, fmt.Errorf("evidence forwarder: nil sink")
		}
		name := strings.TrimSpace(s.Name())
		if name == "" {
			cancel()
			return nil, fmt.Errorf("evidence forwarder: sink name is required")
		}
		if _, dup := seen[name]; dup {
			cancel()
			return nil, fmt.Errorf("evidence forwarder: duplicate sink name %q", name)
		}
		seen[name] = struct{}{}
		q, err := NewQueue(cfg.Dir, name, cfg.MaxQueueDepth)
		if err != nil {
			cancel()
			return nil, err
		}
		f.runners = append(f.runners, &sinkRunner{sink: s, q: q, wake: make(chan struct{}, 1)})
	}

	for _, r := range f.runners {
		f.wg.Add(1)
		go f.run(r)
		if stats, err := r.q.Stats(); err == nil && f.cfg.Metrics != nil {
			f.cfg.Metrics.SetEvidenceQueueDepth(r.sink.Name(), stats.Pending)
		}
	}
	return f, nil
}

func applyForwarderDefaults(cfg *Config) {
	if cfg.MaxQueueDepth <= 0 {
		cfg.MaxQueueDepth = defaultMaxQueueDepth
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultMaxAttempts
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = defaultInitialBackoff
	}
	if cfg.MaxBackoff < cfg.InitialBackoff {
		cfg.MaxBackoff = defaultMaxBackoff
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = defaultRequestTimeout
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = defaultDrainTimeout
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = defaultTickInterval
	}
	if cfg.CheckpointInterval <= 0 {
		cfg.CheckpointInterval = defaultCheckpointInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Jitter == nil {
		cfg.Jitter = rand.Float64
	}
}

// Policy returns the active delivery policy.
func (f *Forwarder) Policy() string { return f.policy }

// SubmitEntry forwards one already-recorded flight-recorder entry.
//
// Under best_effort it enqueues and returns; delivery failures are recorded in
// the queue and metrics. Under fail_closed it delivers synchronously and returns
// an error when any sink cannot confirm the record.
func (f *Forwarder) SubmitEntry(ctx context.Context, entry flightrecorder.Entry) error {
	if f == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	recs, err := f.recordsFor(entry)
	if err != nil {
		return err
	}
	if f.isClosed() {
		return sink.ErrClosed
	}
	switch f.policy {
	case sink.PolicyBestEffort:
		return f.submitAsync(recs)
	case sink.PolicyFailClosed:
		return f.submitSync(ctx, recs)
	default:
		return fmt.Errorf("evidence forwarder: unsupported delivery policy %q", f.policy)
	}
}

func (f *Forwarder) recordsFor(entry flightrecorder.Entry) ([]sink.Record, error) {
	rec, err := sink.RecordFromEntry(entry)
	if err != nil {
		return nil, err
	}
	recs := []sink.Record{rec}
	if f.cfg.PublishCheckpoints && entry.Sequence%uint64(f.cfg.CheckpointInterval) == 0 {
		cp, cerr := sink.CheckpointRecord(entry)
		if cerr != nil {
			return nil, cerr
		}
		recs = append(recs, cp)
	}
	return recs, nil
}

func (f *Forwarder) submitAsync(recs []sink.Record) error {
	var errs []error
	for _, rec := range recs {
		for _, r := range f.runners {
			if _, err := r.q.Enqueue(rec); err != nil {
				if errors.Is(err, sink.ErrQueueFull) {
					if f.cfg.Metrics != nil {
						f.cfg.Metrics.IncEvidenceQueueDrop(r.sink.Name())
					}
				}
				errs = append(errs, fmt.Errorf("sink %q: %w", r.sink.Name(), err))
				continue
			}
			f.notify(r)
			if f.cfg.Metrics != nil {
				if stats, serr := r.q.Stats(); serr == nil {
					f.cfg.Metrics.SetEvidenceQueueDepth(r.sink.Name(), stats.Pending)
				}
			}
		}
	}
	return errors.Join(errs...)
}

func (f *Forwarder) submitSync(ctx context.Context, recs []sink.Record) error {
	var errs []error
	for _, rec := range recs {
		for _, r := range f.runners {
			// Already persisted by an earlier attempt: treat as preserved. The
			// queue depth limit does not apply because no pending item is created.
			if state := r.q.HasRecord(rec); state == stateDelivered {
				continue
			}
			if derr := f.deliverSync(ctx, r, rec); derr != nil {
				if merr := r.q.RecordFailed(rec, derr.Error()); merr != nil {
					errs = append(errs, fmt.Errorf("sink %q: %w", r.sink.Name(), merr))
				}
				errs = append(errs, fmt.Errorf("sink %q: %w", r.sink.Name(), derr))
			}
		}
	}
	return errors.Join(errs...)
}

// deliverSync retries inline and never enqueues a pending item, so a background
// worker can never deliver the same record concurrently.
func (f *Forwarder) deliverSync(ctx context.Context, r *sinkRunner, rec sink.Record) error {
	for attempt := 1; attempt <= f.cfg.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			f.recordFailure(r, err)
			return fmt.Errorf("evidence delivery aborted: %w", err)
		}
		start := time.Now()
		ack, err := f.deliverOnce(ctx, r, rec)
		if err == nil {
			f.recordSuccess(r, ack, start)
			return r.q.RecordDelivered(rec, ack)
		}
		f.recordFailure(r, err)
		if attempt == f.cfg.MaxAttempts {
			return fmt.Errorf("%w: %v", ErrDeliveryFailed, err)
		}
		delay := f.backoff(attempt)
		if serr := sleepContext(ctx, delay); serr != nil {
			return fmt.Errorf("evidence delivery aborted: %w", serr)
		}
	}
	return fmt.Errorf("%w: retry budget exhausted", ErrDeliveryFailed)
}

func (f *Forwarder) deliverOnce(ctx context.Context, r *sinkRunner, rec sink.Record) (sink.Ack, error) {
	reqCtx, cancel := context.WithTimeout(ctx, f.cfg.RequestTimeout)
	defer cancel()
	return r.sink.Deliver(reqCtx, rec)
}

func (f *Forwarder) recordSuccess(r *sinkRunner, ack sink.Ack, start time.Time) {
	if f.cfg.Metrics != nil {
		f.cfg.Metrics.IncEvidenceDelivered(r.sink.Name(), ack.Verified)
		f.cfg.Metrics.ObserveRemoteSinkLatency(r.sink.Name(), time.Since(start).Seconds())
	}
	if stats, err := r.q.Stats(); err == nil && f.cfg.Metrics != nil {
		f.cfg.Metrics.SetEvidenceQueueDepth(r.sink.Name(), stats.Pending)
	}
	r.mu.Lock()
	r.lastError = ""
	r.mu.Unlock()
}

func (f *Forwarder) recordFailure(r *sinkRunner, err error) {
	if err != nil && f.cfg.Metrics != nil {
		f.cfg.Metrics.IncEvidenceDeliveryFailure(r.sink.Name())
	}
	r.mu.Lock()
	r.lastError = truncateError(redact.SanitizeLogString(err.Error()))
	r.lastErrAt = f.now().UTC()
	r.mu.Unlock()
}

func (f *Forwarder) run(r *sinkRunner) {
	defer f.wg.Done()
	ticker := time.NewTicker(f.cfg.TickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-f.ctx.Done():
			return
		case <-r.wake:
		case <-ticker.C:
		}
		f.drainOnce(r)
	}
}

func (f *Forwarder) drainOnce(r *sinkRunner) {
	items, err := r.q.Due(f.now())
	if err != nil {
		f.recordFailure(r, err)
		return
	}
	for _, item := range items {
		if f.ctx.Err() != nil {
			return
		}
		start := time.Now()
		ack, derr := f.deliverOnce(f.ctx, r, item.Record)
		if derr == nil {
			if merr := r.q.MarkDelivered(item, ack); merr != nil {
				f.recordFailure(r, merr)
			} else {
				f.recordSuccess(r, ack, start)
			}
			continue
		}
		f.recordFailure(r, derr)
		if item.Attempts+1 >= f.cfg.MaxAttempts {
			if merr := r.q.MarkFailed(item, derr.Error()); merr != nil {
				f.recordFailure(r, merr)
			}
			continue
		}
		next := f.now().Add(f.backoff(item.Attempts + 1))
		if uerr := r.q.RecordAttempt(item, next, derr.Error()); uerr != nil {
			f.recordFailure(r, uerr)
		}
	}
	if f.cfg.Metrics != nil {
		if stats, serr := r.q.Stats(); serr == nil {
			f.cfg.Metrics.SetEvidenceQueueDepth(r.sink.Name(), stats.Pending)
		}
	}
}

func (f *Forwarder) notify(r *sinkRunner) {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (f *Forwarder) backoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := f.cfg.InitialBackoff
	for i := 1; i < attempt && d < f.cfg.MaxBackoff; i++ {
		d *= 2
	}
	if d > f.cfg.MaxBackoff {
		d = f.cfg.MaxBackoff
	}
	j := f.cfg.Jitter
	if j == nil {
		return d
	}
	frac := j()
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	// Full jitter between 50% and 100% of the capped delay keeps retries
	// spread without collapsing to near-zero waits.
	return d/2 + time.Duration(float64(d/2)*frac)
}

// Stats returns persisted delivery state per sink.
func (f *Forwarder) Stats() ([]QueueStats, error) {
	if f == nil {
		return nil, nil
	}
	out := make([]QueueStats, 0, len(f.runners))
	for _, r := range f.runners {
		stats, err := r.q.Stats()
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		if stats.LastError == "" && r.lastError != "" {
			stats.LastError = r.lastError
			stats.LastErrorAt = r.lastErrAt.Format(time.RFC3339Nano)
		}
		r.mu.Unlock()
		out = append(out, stats)
	}
	return out, nil
}

// QueueDir returns the configured queue base directory.
func (f *Forwarder) QueueDir() string {
	if f == nil {
		return ""
	}
	return f.cfg.Dir
}

// Close stops workers, drains pending records within ctx, and closes sinks.
// Records that cannot be delivered before the deadline stay durable on disk
// and resume on the next start.
func (f *Forwarder) Close(ctx context.Context) error {
	if f == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	f.closeOne.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		f.cancel()
	})
	done := make(chan struct{})
	go func() {
		f.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return fmt.Errorf("evidence forwarder: drain did not finish: %w", ctx.Err())
	}
	var errs []error
	// Workers have stopped, so a final synchronous drain cannot race them for
	// the same record. Records still undeliverable at the deadline stay pending.
	if derr := f.drainAll(ctx); derr != nil {
		errs = append(errs, derr)
	}
	for _, r := range f.runners {
		if err := r.sink.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// drainAll attempts a final synchronous delivery pass for every sink until the
// queue is empty or the context deadline is reached. It never creates queue
// entries; failed attempts are recorded on the existing pending items.
func (f *Forwarder) drainAll(ctx context.Context) error {
	var errs []error
	for _, r := range f.runners {
		for {
			if ctx.Err() != nil {
				errs = append(errs, fmt.Errorf("evidence forwarder: pending queue for sink %q not fully drained: %w", r.sink.Name(), ctx.Err()))
				break
			}
			items, err := r.q.Due(f.now())
			if err != nil {
				errs = append(errs, fmt.Errorf("read pending queue for sink %q: %w", r.sink.Name(), err))
				break
			}
			if len(items) == 0 {
				break
			}
			progress := false
			for _, item := range items {
				if ctx.Err() != nil {
					break
				}
				start := time.Now()
				ack, derr := f.deliverOnce(ctx, r, item.Record)
				if derr == nil {
					if merr := r.q.MarkDelivered(item, ack); merr != nil {
						errs = append(errs, fmt.Errorf("mark delivered for sink %q: %w", r.sink.Name(), merr))
					}
					f.recordSuccess(r, ack, start)
					progress = true
					continue
				}
				f.recordFailure(r, derr)
				if item.Attempts+1 >= f.cfg.MaxAttempts {
					if merr := r.q.MarkFailed(item, derr.Error()); merr != nil {
						errs = append(errs, fmt.Errorf("mark failed for sink %q: %w", r.sink.Name(), merr))
					}
					progress = true
					continue
				}
				if uerr := r.q.RecordAttempt(item, f.now().Add(f.backoff(item.Attempts+1)), derr.Error()); uerr != nil {
					errs = append(errs, fmt.Errorf("record attempt for sink %q: %w", r.sink.Name(), uerr))
				}
			}
			if !progress {
				// Every remaining record failed in this pass and was rescheduled.
				// Stop instead of spinning; they stay durable for the next start.
				break
			}
		}
	}
	return errors.Join(errs...)
}

func (f *Forwarder) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *Forwarder) now() time.Time {
	return f.cfg.Now().UTC()
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
