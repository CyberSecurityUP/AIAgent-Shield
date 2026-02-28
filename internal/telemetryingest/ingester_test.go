package telemetryingest

import (
	"context"
	"testing"
	"time"

	"github.com/agentshield/agentshield/pkg/telemetry"
)

// validEvent returns a properly formed event that passes validation.
func validEvent(id string) *telemetry.Event {
	return &telemetry.Event{
		EventID:       id,
		TenantID:      "tenant-1",
		InterceptType: "input",
		Decision:      "allow",
		RuleName:      "test-rule",
		ContentHash:   "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		ContentLength: 42,
		LatencyNs:     1000,
	}
}

// TestIngest_WriterReceivesBatches verifies that ingested events are
// batched and delivered to the writer.
func TestIngest_WriterReceivesBatches(t *testing.T) {
	writer := &InMemoryWriter{}
	ing := NewIngester(writer,
		WithBatchSize(3),
		WithFlushInterval(1*time.Hour),
		WithMaxEventsPerSecond(1000),
	)

	ctx := context.Background()

	// Ingest 3 events to trigger a batch flush.
	for i := 0; i < 3; i++ {
		if err := ing.Ingest(ctx, validEvent("evt-batch")); err != nil {
			t.Fatalf("Ingest failed: %v", err)
		}
	}

	events := writer.Events()
	if len(events) != 3 {
		t.Errorf("expected 3 events in writer, got %d", len(events))
	}

	_ = ing.Close(ctx)
}

// TestIngest_FlushDelivers verifies that Flush sends partial batches.
func TestIngest_FlushDelivers(t *testing.T) {
	writer := &InMemoryWriter{}
	ing := NewIngester(writer,
		WithBatchSize(100),
		WithFlushInterval(1*time.Hour),
	)

	ctx := context.Background()

	// Ingest 2 events (less than batch size).
	for i := 0; i < 2; i++ {
		if err := ing.Ingest(ctx, validEvent("evt-flush")); err != nil {
			t.Fatalf("Ingest failed: %v", err)
		}
	}

	// Explicit flush.
	if err := ing.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	events := writer.Events()
	if len(events) != 2 {
		t.Errorf("expected 2 events after flush, got %d", len(events))
	}

	_ = ing.Close(ctx)
}

// TestValidation_RejectsEventsWithPII verifies that events containing
// PII patterns in any field are rejected.
func TestValidation_RejectsEventsWithPII(t *testing.T) {
	writer := &InMemoryWriter{}
	ing := NewIngester(writer, WithBatchSize(100))
	defer ing.Close(context.Background())

	ctx := context.Background()

	tests := []struct {
		name  string
		event *telemetry.Event
	}{
		{
			name: "SSN in EventID",
			event: &telemetry.Event{
				EventID:     "123-45-6789",
				ContentHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			},
		},
		{
			name: "email in RuleName",
			event: &telemetry.Event{
				EventID:     "evt-1",
				RuleName:    "rule for user@example.com",
				ContentHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			},
		},
		{
			name: "phone in Decision",
			event: &telemetry.Event{
				EventID:     "evt-2",
				Decision:    "blocked due to 555-867-5309",
				ContentHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			},
		},
		{
			name: "invalid content hash",
			event: &telemetry.Event{
				EventID:     "evt-3",
				ContentHash: "not-a-hex-hash",
			},
		},
		{
			name:  "nil event",
			event: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ing.Ingest(ctx, tc.event)
			if err == nil {
				t.Error("expected validation error, got nil")
			}
		})
	}

	// No events should have reached the writer.
	events := writer.Events()
	if len(events) != 0 {
		t.Errorf("expected 0 events in writer (all invalid), got %d", len(events))
	}
}

// TestRateLimiting verifies that the rate limiter rejects events
// when the limit is exceeded.
func TestRateLimiting(t *testing.T) {
	writer := &InMemoryWriter{}
	ing := NewIngester(writer,
		WithMaxEventsPerSecond(5),
		WithBatchSize(100),
		WithFlushInterval(1*time.Hour),
	)
	defer ing.Close(context.Background())

	ctx := context.Background()

	// Emit more events than the rate limit allows.
	var accepted, rejected int
	for i := 0; i < 20; i++ {
		err := ing.Ingest(ctx, validEvent("evt-rate"))
		if err != nil {
			rejected++
		} else {
			accepted++
		}
	}

	// We should have accepted at most maxEventsPerSecond events.
	if accepted > 5 {
		t.Errorf("expected at most 5 accepted events, got %d", accepted)
	}
	if rejected == 0 {
		t.Error("expected some events to be rate-limited, but none were rejected")
	}
}

// TestClose_FlushesRemaining verifies that Close flushes any remaining
// buffered events before stopping.
func TestClose_FlushesRemaining(t *testing.T) {
	writer := &InMemoryWriter{}
	ing := NewIngester(writer,
		WithBatchSize(100),
		WithFlushInterval(1*time.Hour),
	)

	ctx := context.Background()

	// Ingest a few events.
	for i := 0; i < 4; i++ {
		_ = ing.Ingest(ctx, validEvent("evt-close"))
	}

	// Close should flush remaining.
	if err := ing.Close(ctx); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	events := writer.Events()
	if len(events) != 4 {
		t.Errorf("expected 4 events flushed on close, got %d", len(events))
	}
}
