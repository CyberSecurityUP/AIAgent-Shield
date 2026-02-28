// Package telemetry defines the telemetry emitter interface and provides
// a no-op implementation as a placeholder for full telemetry in Phase 6.
package telemetry

import (
	"context"
	"time"
)

// Emitter is the interface for sending telemetry events.
type Emitter interface {
	Emit(ctx context.Context, event *Event) error
	Flush(ctx context.Context) error
	Close() error
}

// Event represents a single telemetry event captured during interception.
type Event struct {
	EventID       string
	Timestamp     time.Time
	TenantID      string
	InterceptType string
	Decision      string
	RuleName      string
	ContentHash   string
	ContentLength int
	LatencyNs     int64
}

// NoopEmitter is a telemetry emitter that discards all events.
// It implements the Emitter interface and is used as a default
// when no real telemetry backend is configured.
type NoopEmitter struct{}

// NewNoopEmitter creates a new NoopEmitter.
func NewNoopEmitter() *NoopEmitter {
	return &NoopEmitter{}
}

// Emit discards the event and returns nil.
func (n *NoopEmitter) Emit(_ context.Context, _ *Event) error {
	return nil
}

// Flush is a no-op and returns nil.
func (n *NoopEmitter) Flush(_ context.Context) error {
	return nil
}

// Close is a no-op and returns nil.
func (n *NoopEmitter) Close() error {
	return nil
}

// Compile-time assertion that NoopEmitter implements Emitter.
var _ Emitter = (*NoopEmitter)(nil)
