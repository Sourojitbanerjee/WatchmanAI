// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const (
	defaultExporterQueue   = 1024
	defaultExporterRetries = 3
	defaultExporterBackoff = 250 * time.Millisecond
	maxDedupeEntries       = 4096
)

// ExporterStats reports one exporter's delivery state.
type ExporterStats struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	Queued     int    `json:"queued"`
	Exported   uint64 `json:"exported"`
	Failed     uint64 `json:"failed"`
	Dropped    uint64 `json:"dropped"`
	Duplicates uint64 `json:"duplicates"`
	LastError  string `json:"last_error,omitempty"`
}

// RunnerOptions configures a bounded exporter worker.
type RunnerOptions struct {
	Exporter       Exporter
	Type           string
	QueueSize      int
	MaxRetries     int
	InitialBackoff time.Duration
	MinLevel       string
	Registry       *Registry
}

// Runner serializes exporter delivery through a bounded queue with retries,
// per-event deduplication, and graceful shutdown.
type Runner struct {
	exp        Exporter
	kind       string
	queue      chan Event
	maxRetries int
	backoff    time.Duration
	minLevel   int
	reg        *Registry

	mu         sync.Mutex
	exported   uint64
	failed     uint64
	dropped    uint64
	duplicates uint64
	lastError  string
	seen       map[string]struct{}
	seenOrder  []string

	started bool
	stop    chan struct{}
	closed  chan struct{}
	once    sync.Once
}

// NewRunner builds a runner. Call Start to spawn the worker.
func NewRunner(opts RunnerOptions) (*Runner, error) {
	if opts.Exporter == nil {
		return nil, fmt.Errorf("telemetry runner: exporter is required")
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = defaultExporterQueue
	}
	if opts.QueueSize > 1_000_000 {
		return nil, fmt.Errorf("telemetry runner: queue size %d exceeds 1000000", opts.QueueSize)
	}
	if opts.MaxRetries < 0 {
		return nil, fmt.Errorf("telemetry runner: max retries must be >= 0")
	}
	if opts.MaxRetries == 0 {
		opts.MaxRetries = defaultExporterRetries
	}
	if opts.InitialBackoff <= 0 {
		opts.InitialBackoff = defaultExporterBackoff
	}
	return &Runner{
		exp:        opts.Exporter,
		kind:       opts.Type,
		queue:      make(chan Event, opts.QueueSize),
		maxRetries: opts.MaxRetries,
		backoff:    opts.InitialBackoff,
		minLevel:   LevelRank(opts.MinLevel),
		reg:        opts.Registry,
		seen:       map[string]struct{}{},
		stop:       make(chan struct{}),
		closed:     make(chan struct{}),
	}, nil
}

// Name returns the exporter name.
func (r *Runner) Name() string { return r.exp.Name() }

// Start spawns the delivery worker exactly once.
func (r *Runner) Start() {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return
	}
	r.started = true
	r.mu.Unlock()
	go r.loop()
}

// Emit enqueues an event. It returns false when the event was dropped because
// the queue is full; drops are counted and never silently ignored.
func (r *Runner) Emit(ev Event) bool {
	if LevelRank(ev.Level) < r.minLevel {
		return true
	}
	select {
	case r.queue <- ev:
		r.setQueueDepth()
		return true
	default:
		r.mu.Lock()
		r.dropped++
		r.mu.Unlock()
		if r.reg != nil {
			r.reg.Inc("watchman_telemetry_dropped_total", r.exp.Name())
		}
		return false
	}
}

func (r *Runner) loop() {
	defer close(r.closed)
	for {
		select {
		case ev := <-r.queue:
			r.deliver(ev)
			r.setQueueDepth()
		case <-r.stop:
			// Drain what is already queued, then exit.
			for {
				select {
				case ev := <-r.queue:
					r.deliver(ev)
				default:
					r.setQueueDepth()
					return
				}
			}
		}
	}
}

func (r *Runner) deliver(ev Event) {
	if !r.markSeen(ev.ID()) {
		r.mu.Lock()
		r.duplicates++
		r.mu.Unlock()
		return
	}
	var lastErr error
	stopped := false
	for attempt := 0; attempt <= r.maxRetries && !stopped; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := r.exp.Export(ctx, ev)
		cancel()
		if err == nil {
			r.mu.Lock()
			r.exported++
			r.mu.Unlock()
			if r.reg != nil {
				r.reg.Inc("watchman_telemetry_exported_total", r.exp.Name())
			}
			return
		}
		lastErr = err
		if attempt < r.maxRetries {
			timer := time.NewTimer(r.backoff * time.Duration(1<<uint(attempt)))
			select {
			case <-r.stop:
				timer.Stop()
				stopped = true
			case <-timer.C:
			}
		}
	}
	r.mu.Lock()
	r.failed++
	r.lastError = lastErr.Error()
	r.mu.Unlock()
	if r.reg != nil {
		r.reg.Inc("watchman_telemetry_export_failures_total", r.exp.Name())
	}
}

func (r *Runner) markSeen(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[id]; ok {
		return false
	}
	if len(r.seenOrder) >= maxDedupeEntries {
		oldest := r.seenOrder[0]
		r.seenOrder = r.seenOrder[1:]
		delete(r.seen, oldest)
	}
	r.seen[id] = struct{}{}
	r.seenOrder = append(r.seenOrder, id)
	return true
}

func (r *Runner) setQueueDepth() {
	if r.reg == nil {
		return
	}
	r.reg.Set("watchman_telemetry_queue_depth", float64(len(r.queue)), r.exp.Name())
}

// Close stops the worker, drains queued events within ctx, and closes the exporter.
func (r *Runner) Close(ctx context.Context) error {
	r.once.Do(func() { close(r.stop) })
	r.mu.Lock()
	started := r.started
	r.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	if started {
		select {
		case <-r.closed:
		case <-ctx.Done():
			return fmt.Errorf("telemetry exporter %q: drain did not finish: %w", r.exp.Name(), ctx.Err())
		}
	}
	return r.exp.Close()
}

// Stats returns a snapshot of exporter counters.
func (r *Runner) Stats() ExporterStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ExporterStats{
		Name:       r.exp.Name(),
		Type:       r.kind,
		Queued:     len(r.queue),
		Exported:   r.exported,
		Failed:     r.failed,
		Dropped:    r.dropped,
		Duplicates: r.duplicates,
		LastError:  r.lastError,
	}
}
