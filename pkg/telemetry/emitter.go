package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sync"
	"time"
)

// Default configuration values for BufferedEmitter.
const (
	defaultBatchSize     = 100
	defaultFlushInterval = 5 * time.Second
	defaultMaxRetries    = 3
	defaultChannelSize   = 10000
)

// EmitterOption is a functional option for configuring a BufferedEmitter.
type EmitterOption func(*BufferedEmitter)

// WithBatchSize sets the number of events to accumulate before flushing.
func WithBatchSize(n int) EmitterOption {
	return func(e *BufferedEmitter) {
		if n > 0 {
			e.batchSize = n
		}
	}
}

// WithFlushInterval sets the maximum duration between flushes.
func WithFlushInterval(d time.Duration) EmitterOption {
	return func(e *BufferedEmitter) {
		if d > 0 {
			e.flushInterval = d
		}
	}
}

// WithMaxRetries sets the maximum number of retry attempts on HTTP failure.
func WithMaxRetries(n int) EmitterOption {
	return func(e *BufferedEmitter) {
		if n >= 0 {
			e.maxRetries = n
		}
	}
}

// WithHTTPClient sets a custom HTTP client for sending telemetry batches.
func WithHTTPClient(c *http.Client) EmitterOption {
	return func(e *BufferedEmitter) {
		if c != nil {
			e.httpClient = c
		}
	}
}

// BufferedEmitter implements Emitter with async batching, a ring buffer
// (drop-oldest-on-full), and retry with exponential backoff.
type BufferedEmitter struct {
	endpoint      string
	batchSize     int
	flushInterval time.Duration
	maxRetries    int
	httpClient    *http.Client

	eventCh  chan *Event
	flushCh  chan chan error
	stopCh   chan struct{}
	stoppedC chan struct{}

	mu      sync.Mutex
	closed  bool
}

// NewBufferedEmitter creates a new BufferedEmitter that sends JSON POST
// requests to the given endpoint. The background goroutine is started
// immediately and flushes when the batch is full or the interval expires.
func NewBufferedEmitter(endpoint string, opts ...EmitterOption) *BufferedEmitter {
	e := &BufferedEmitter{
		endpoint:      endpoint,
		batchSize:     defaultBatchSize,
		flushInterval: defaultFlushInterval,
		maxRetries:    defaultMaxRetries,
		httpClient:    &http.Client{Timeout: 30 * time.Second},
		eventCh:       make(chan *Event, defaultChannelSize),
		flushCh:       make(chan chan error, 1),
		stopCh:        make(chan struct{}),
		stoppedC:      make(chan struct{}),
	}

	for _, opt := range opts {
		opt(e)
	}

	go e.run()

	return e
}

// Emit adds an event to the channel in a non-blocking manner. If the channel
// is full, the oldest event is dropped (ring buffer behavior) to ensure the
// caller is never blocked.
func (e *BufferedEmitter) Emit(_ context.Context, event *Event) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return fmt.Errorf("emitter is closed")
	}
	e.mu.Unlock()

	select {
	case e.eventCh <- event:
		// Event enqueued successfully.
	default:
		// Channel is full — drop the oldest event to make room.
		select {
		case <-e.eventCh:
		default:
		}
		// Try again (best effort).
		select {
		case e.eventCh <- event:
		default:
		}
	}

	return nil
}

// Flush forces an immediate flush of all buffered events. It blocks until
// the flush completes or the context is cancelled.
func (e *BufferedEmitter) Flush(ctx context.Context) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return fmt.Errorf("emitter is closed")
	}
	e.mu.Unlock()

	errCh := make(chan error, 1)
	select {
	case e.flushCh <- errCh:
	case <-ctx.Done():
		return ctx.Err()
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close flushes any remaining events and stops the background goroutine.
func (e *BufferedEmitter) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	e.mu.Unlock()

	close(e.stopCh)
	<-e.stoppedC
	return nil
}

// run is the background goroutine that collects events and flushes them.
func (e *BufferedEmitter) run() {
	defer close(e.stoppedC)

	ticker := time.NewTicker(e.flushInterval)
	defer ticker.Stop()

	var batch []*Event

	for {
		select {
		case event := <-e.eventCh:
			batch = append(batch, event)
			if len(batch) >= e.batchSize {
				_ = e.sendBatch(batch)
				batch = nil
			}

		case errCh := <-e.flushCh:
			// Drain the event channel into the batch.
			batch = e.drainInto(batch)
			var err error
			if len(batch) > 0 {
				err = e.sendBatch(batch)
				batch = nil
			}
			errCh <- err

		case <-ticker.C:
			batch = e.drainInto(batch)
			if len(batch) > 0 {
				_ = e.sendBatch(batch)
				batch = nil
			}

		case <-e.stopCh:
			// Drain remaining events and flush.
			batch = e.drainInto(batch)
			if len(batch) > 0 {
				_ = e.sendBatch(batch)
			}
			return
		}
	}
}

// drainInto reads all currently buffered events from the channel into the batch.
func (e *BufferedEmitter) drainInto(batch []*Event) []*Event {
	for {
		select {
		case event := <-e.eventCh:
			batch = append(batch, event)
		default:
			return batch
		}
	}
}

// sendBatch sends a batch of events as a JSON POST to the configured endpoint.
// It retries with exponential backoff on failure.
func (e *BufferedEmitter) sendBatch(batch []*Event) error {
	body, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("telemetry: marshal batch: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt <= e.maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(math.Pow(2, float64(attempt-1))) * 100 * time.Millisecond
			time.Sleep(backoff)
		}

		req, err := http.NewRequest(http.MethodPost, e.endpoint, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("telemetry: create request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := e.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("telemetry: server returned %d", resp.StatusCode)
	}

	return fmt.Errorf("telemetry: send batch failed after %d retries: %w", e.maxRetries, lastErr)
}

// Compile-time assertion that BufferedEmitter implements Emitter.
var _ Emitter = (*BufferedEmitter)(nil)
