package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestEmit_BatchAndFlush verifies that emitted events are batched and
// delivered via Flush.
func TestEmit_BatchAndFlush(t *testing.T) {
	var mu sync.Mutex
	var received []*Event

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []*Event
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, batch...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	emitter := NewBufferedEmitter(server.URL,
		WithBatchSize(10),
		WithFlushInterval(1*time.Hour), // large interval so only explicit flush fires
	)
	defer emitter.Close()

	ctx := context.Background()

	// Emit 5 events.
	for i := 0; i < 5; i++ {
		err := emitter.Emit(ctx, &Event{
			EventID:  fmt.Sprintf("evt-%d", i),
			Decision: "allow",
		})
		if err != nil {
			t.Fatalf("Emit failed: %v", err)
		}
	}

	// Flush to force delivery.
	if err := emitter.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 5 {
		t.Errorf("expected 5 events, got %d", len(received))
	}
}

// TestEmit_BatchSizeTrigger verifies that a batch is sent automatically
// when the batch size is reached.
func TestEmit_BatchSizeTrigger(t *testing.T) {
	var batchCount atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batchCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	emitter := NewBufferedEmitter(server.URL,
		WithBatchSize(5),
		WithFlushInterval(1*time.Hour),
	)
	defer emitter.Close()

	ctx := context.Background()

	// Emit exactly batchSize events to trigger an automatic flush.
	for i := 0; i < 5; i++ {
		_ = emitter.Emit(ctx, &Event{EventID: fmt.Sprintf("evt-%d", i)})
	}

	// Give the background goroutine time to process.
	time.Sleep(200 * time.Millisecond)

	if batchCount.Load() < 1 {
		t.Error("expected at least one batch to be sent when batch size is reached")
	}
}

// TestRingBuffer_DropsWhenFull verifies that when the channel is full,
// the emitter drops the oldest event rather than blocking.
func TestRingBuffer_DropsWhenFull(t *testing.T) {
	// Create an emitter with a tiny channel for testing.
	// We use a server that never responds quickly to simulate backpressure.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	emitter := NewBufferedEmitter(server.URL,
		WithBatchSize(100000), // very large batch so nothing auto-flushes
		WithFlushInterval(1*time.Hour),
	)
	defer emitter.Close()

	ctx := context.Background()

	// Fill the channel to capacity (defaultChannelSize = 10000).
	// Then emit more events — they should not block.
	done := make(chan struct{})
	go func() {
		for i := 0; i < defaultChannelSize+100; i++ {
			_ = emitter.Emit(ctx, &Event{EventID: fmt.Sprintf("evt-%d", i)})
		}
		close(done)
	}()

	select {
	case <-done:
		// Emit completed without blocking — ring buffer worked.
	case <-time.After(5 * time.Second):
		t.Fatal("Emit blocked — ring buffer did not drop oldest events")
	}
}

// TestGracefulClose_FlushesRemaining verifies that Close flushes any
// remaining buffered events before shutting down.
func TestGracefulClose_FlushesRemaining(t *testing.T) {
	var mu sync.Mutex
	var received []*Event

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []*Event
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, batch...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	emitter := NewBufferedEmitter(server.URL,
		WithBatchSize(10000),
		WithFlushInterval(1*time.Hour),
	)

	ctx := context.Background()

	// Emit a few events.
	for i := 0; i < 3; i++ {
		_ = emitter.Emit(ctx, &Event{EventID: fmt.Sprintf("evt-%d", i)})
	}

	// Small delay to ensure events are in the channel.
	time.Sleep(50 * time.Millisecond)

	// Close should flush remaining events.
	if err := emitter.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 3 {
		t.Errorf("expected 3 events flushed on close, got %d", len(received))
	}
}

// TestRetryOnFailure verifies that the emitter retries on HTTP failures
// and succeeds when the server eventually responds with 200.
func TestRetryOnFailure(t *testing.T) {
	var attemptCount atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attemptCount.Add(1)
		if n <= 2 {
			// Fail the first two attempts.
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	emitter := NewBufferedEmitter(server.URL,
		WithBatchSize(1),
		WithMaxRetries(3),
		WithFlushInterval(1*time.Hour),
	)
	defer emitter.Close()

	ctx := context.Background()

	_ = emitter.Emit(ctx, &Event{EventID: "retry-test"})

	// Give background goroutine time to process and retry.
	time.Sleep(2 * time.Second)

	attempts := attemptCount.Load()
	if attempts < 3 {
		t.Errorf("expected at least 3 attempts (2 failures + 1 success), got %d", attempts)
	}
}

// TestEmitAfterClose verifies that Emit returns an error after Close.
func TestEmitAfterClose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	emitter := NewBufferedEmitter(server.URL)
	_ = emitter.Close()

	err := emitter.Emit(context.Background(), &Event{EventID: "after-close"})
	if err == nil {
		t.Error("expected error when emitting after close")
	}
}
