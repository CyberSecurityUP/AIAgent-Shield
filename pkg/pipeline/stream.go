package pipeline

import (
	"context"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// StreamChunk represents a single chunk in a streaming response. Streaming
// pipelines process content incrementally, making a decision on each chunk
// as it arrives.
type StreamChunk struct {
	// Data is the raw bytes of this chunk.
	Data []byte

	// Index is the zero-based position of this chunk in the stream.
	Index int

	// Final indicates that this is the last chunk in the stream.
	Final bool
}

// StreamHandler processes a single chunk in a streaming interception context.
// It returns a decision result, possibly modified chunk bytes, and an error.
// When the decision is ALLOW or SANITIZE, the returned bytes replace the
// chunk data for downstream consumers. When the decision is DENY, the
// returned bytes may be nil.
type StreamHandler func(ctx context.Context, ictx *intercept.Context, chunk StreamChunk) (*decision.Result, []byte, error)

// StreamInterceptor is middleware that wraps a StreamHandler, analogous to
// Interceptor for the non-streaming pipeline.
type StreamInterceptor func(next StreamHandler) StreamHandler

// StreamPipeline is an ordered chain of stream interceptors wrapping a core
// StreamHandler. It mirrors the design of Pipeline but operates on individual
// chunks rather than complete payloads.
type StreamPipeline struct {
	interceptors []StreamInterceptor
	handler      StreamHandler
}

// NewStreamPipeline creates a streaming pipeline with the given core handler
// and optional interceptors. Interceptors are applied in the order provided:
// the first interceptor is the outermost layer.
func NewStreamPipeline(core StreamHandler, interceptors ...StreamInterceptor) *StreamPipeline {
	return &StreamPipeline{
		interceptors: interceptors,
		handler:      core,
	}
}

// ProcessChunk runs a single chunk through the full streaming pipeline.
// It builds the middleware chain (outermost first) and invokes it.
func (sp *StreamPipeline) ProcessChunk(ctx context.Context, ictx *intercept.Context, chunk StreamChunk) (*decision.Result, []byte, error) {
	h := sp.handler
	for i := len(sp.interceptors) - 1; i >= 0; i-- {
		h = sp.interceptors[i](h)
	}
	return h(ctx, ictx, chunk)
}
