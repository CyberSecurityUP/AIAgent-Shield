// Package pipeline implements the interception pipeline with a middleware chain
// that wraps a core handler (typically the policy evaluator).
package pipeline

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// Handler processes an interception context and returns a decision result.
type Handler func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error)

// Interceptor is middleware that wraps a Handler.
type Interceptor func(next Handler) Handler

// Pipeline is an ordered chain of interceptors.
type Pipeline struct {
	interceptors []Interceptor
	handler      Handler // the core handler (usually the evaluator)
}

// New creates a pipeline with the given core handler and optional interceptors.
// Interceptors are applied in the order provided: the first interceptor is the
// outermost layer (runs first on the way in, last on the way out).
func New(coreHandler Handler, interceptors ...Interceptor) *Pipeline {
	return &Pipeline{
		interceptors: interceptors,
		handler:      coreHandler,
	}
}

// Execute runs the full pipeline: all interceptors wrapping the core handler.
func (p *Pipeline) Execute(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
	// Build the chain from inside out: start with the core handler,
	// then wrap with interceptors in reverse order so that the first
	// interceptor in the slice is the outermost.
	h := p.handler
	for i := len(p.interceptors) - 1; i >= 0; i-- {
		h = p.interceptors[i](h)
	}
	return h(ctx, ictx)
}

// RecoveryInterceptor returns an interceptor that recovers from panics in
// downstream handlers and returns a DENY result with an internal error.
func RecoveryInterceptor() Interceptor {
	return func(next Handler) Handler {
		return func(ctx context.Context, ictx *intercept.Context) (result *decision.Result, err error) {
			defer func() {
				if r := recover(); r != nil {
					result = decision.DenyResult("internal_error", fmt.Sprintf("panic recovered: %v", r))
					err = nil
				}
			}()
			return next(ctx, ictx)
		}
	}
}

// TracingInterceptor returns an interceptor that ensures the interception
// context has a RequestID. If none is set, a UUID v4 is generated.
func TracingInterceptor() Interceptor {
	return func(next Handler) Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.RequestID == "" {
				ictx.RequestID = uuidV4()
			}
			return next(ctx, ictx)
		}
	}
}

// TimingInterceptor returns an interceptor that records how long the
// downstream handler took by setting LatencyNs on the Result.
func TimingInterceptor() Interceptor {
	return func(next Handler) Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			start := time.Now()
			result, err := next(ctx, ictx)
			elapsed := time.Since(start).Nanoseconds()
			if result != nil {
				result.LatencyNs = elapsed
			}
			return result, err
		}
	}
}

// AuditInterceptor returns an interceptor that calls the provided callback
// after the handler runs, passing the interception context and result for
// telemetry or audit logging purposes.
func AuditInterceptor(callback func(ictx *intercept.Context, result *decision.Result)) Interceptor {
	return func(next Handler) Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			result, err := next(ctx, ictx)
			if callback != nil {
				callback(ictx, result)
			}
			return result, err
		}
	}
}

// uuidV4 generates a random UUID v4 string.
func uuidV4() string {
	var uuid [16]byte
	_, _ = rand.Read(uuid[:])
	uuid[6] = (uuid[6] & 0x0f) | 0x40 // version 4
	uuid[8] = (uuid[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:16])
}
