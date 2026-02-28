// Package telemetryingest receives, validates, rate-limits, and batches
// telemetry events before writing them to a backend.
package telemetryingest

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/agentshield/agentshield/pkg/telemetry"
)

// Default configuration values.
const (
	defaultMaxEventsPerSecond = 1000
	defaultIngestBatchSize    = 100
	defaultIngestFlushInterval = 5 * time.Second
)

// Writer is the interface for writing batches of telemetry events to a backend.
type Writer interface {
	WriteBatch(ctx context.Context, events []*telemetry.Event) error
}

// InMemoryWriter is a Writer implementation that stores events in memory,
// intended for testing purposes.
type InMemoryWriter struct {
	mu     sync.Mutex
	events []*telemetry.Event
}

// WriteBatch appends the batch of events to the in-memory store.
func (w *InMemoryWriter) WriteBatch(_ context.Context, events []*telemetry.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, events...)
	return nil
}

// Events returns a copy of all stored events.
func (w *InMemoryWriter) Events() []*telemetry.Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*telemetry.Event, len(w.events))
	copy(out, w.events)
	return out
}

// Option is a functional option for configuring an Ingester.
type Option func(*Ingester)

// WithMaxEventsPerSecond sets the rate limit for event ingestion.
func WithMaxEventsPerSecond(n int) Option {
	return func(ing *Ingester) {
		if n > 0 {
			ing.maxEventsPerSecond = n
		}
	}
}

// WithBatchSize sets the batch size for the ingester.
func WithBatchSize(n int) Option {
	return func(ing *Ingester) {
		if n > 0 {
			ing.batchSize = n
		}
	}
}

// WithFlushInterval sets the flush interval for the ingester.
func WithFlushInterval(d time.Duration) Option {
	return func(ing *Ingester) {
		if d > 0 {
			ing.flushInterval = d
		}
	}
}

// Ingester receives telemetry events, validates them, applies rate limiting,
// and flushes them to a Writer in batches.
type Ingester struct {
	writer             Writer
	maxEventsPerSecond int
	batchSize          int
	flushInterval      time.Duration

	mu         sync.Mutex
	batch      []*telemetry.Event
	ticker     *time.Ticker
	stopCh     chan struct{}
	stoppedCh  chan struct{}

	// Rate limiter state.
	rateMu       sync.Mutex
	tokenBucket  int
	lastRefill   time.Time
}

// NewIngester creates a new Ingester with the given Writer and options.
// The background flush goroutine is started immediately.
func NewIngester(writer Writer, opts ...Option) *Ingester {
	ing := &Ingester{
		writer:             writer,
		maxEventsPerSecond: defaultMaxEventsPerSecond,
		batchSize:          defaultIngestBatchSize,
		flushInterval:      defaultIngestFlushInterval,
		stopCh:             make(chan struct{}),
		stoppedCh:          make(chan struct{}),
		lastRefill:         time.Now(),
	}

	for _, opt := range opts {
		opt(ing)
	}

	ing.tokenBucket = ing.maxEventsPerSecond

	ing.ticker = time.NewTicker(ing.flushInterval)
	go ing.run()

	return ing
}

// Ingest validates and ingests a single telemetry event. It returns an error
// if the event fails validation or if the rate limit is exceeded.
func (ing *Ingester) Ingest(ctx context.Context, event *telemetry.Event) error {
	if err := ing.validate(event); err != nil {
		return fmt.Errorf("telemetryingest: validation failed: %w", err)
	}

	if !ing.allowEvent() {
		return fmt.Errorf("telemetryingest: rate limit exceeded")
	}

	ing.mu.Lock()
	ing.batch = append(ing.batch, event)
	shouldFlush := len(ing.batch) >= ing.batchSize
	var toFlush []*telemetry.Event
	if shouldFlush {
		toFlush = ing.batch
		ing.batch = nil
	}
	ing.mu.Unlock()

	if shouldFlush && len(toFlush) > 0 {
		return ing.writer.WriteBatch(ctx, toFlush)
	}

	return nil
}

// Flush forces an immediate flush of all buffered events.
func (ing *Ingester) Flush(ctx context.Context) error {
	ing.mu.Lock()
	toFlush := ing.batch
	ing.batch = nil
	ing.mu.Unlock()

	if len(toFlush) == 0 {
		return nil
	}

	return ing.writer.WriteBatch(ctx, toFlush)
}

// Close stops the background goroutine and flushes any remaining events.
func (ing *Ingester) Close(ctx context.Context) error {
	close(ing.stopCh)
	<-ing.stoppedCh
	return ing.Flush(ctx)
}

// run is the background goroutine that periodically flushes the batch.
func (ing *Ingester) run() {
	defer close(ing.stoppedCh)
	for {
		select {
		case <-ing.ticker.C:
			_ = ing.Flush(context.Background())
		case <-ing.stopCh:
			ing.ticker.Stop()
			return
		}
	}
}

// validate checks that an event is safe to ingest: content hash must be
// valid hex and no field may contain PII patterns.
func (ing *Ingester) validate(event *telemetry.Event) error {
	if event == nil {
		return fmt.Errorf("event is nil")
	}

	// Content hash must be a valid hex-encoded SHA-256 hash.
	if event.ContentHash != "" && !telemetry.IsHexHash(event.ContentHash) {
		return fmt.Errorf("content hash is not valid hex SHA-256: %s", event.ContentHash)
	}

	// Check all string fields for PII patterns.
	fields := map[string]string{
		"EventID":       event.EventID,
		"TenantID":      event.TenantID,
		"InterceptType": event.InterceptType,
		"Decision":      event.Decision,
		"RuleName":      event.RuleName,
		"ContentHash":   event.ContentHash,
	}

	for name, value := range fields {
		if telemetry.ContainsPII(value) {
			return fmt.Errorf("field %q contains PII", name)
		}
	}

	return nil
}

// allowEvent implements a simple token bucket rate limiter.
func (ing *Ingester) allowEvent() bool {
	ing.rateMu.Lock()
	defer ing.rateMu.Unlock()

	now := time.Now()
	elapsed := now.Sub(ing.lastRefill)

	// Refill tokens based on elapsed time.
	if elapsed >= time.Second {
		periods := int(elapsed / time.Second)
		ing.tokenBucket += periods * ing.maxEventsPerSecond
		if ing.tokenBucket > ing.maxEventsPerSecond {
			ing.tokenBucket = ing.maxEventsPerSecond
		}
		ing.lastRefill = ing.lastRefill.Add(time.Duration(periods) * time.Second)
	}

	if ing.tokenBucket > 0 {
		ing.tokenBucket--
		return true
	}

	return false
}
