package pipeline

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
)

func allowHandler(_ context.Context, _ *intercept.Context) (*decision.Result, error) {
	return decision.AllowResult(), nil
}

func TestEmptyPipeline(t *testing.T) {
	p := New(allowHandler)
	ictx := intercept.NewContext(intercept.UserInput)
	result, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result.Decision)
	}
}

func TestSingleInterceptor(t *testing.T) {
	var called bool
	interceptor := func(next Handler) Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			called = true
			return next(ctx, ictx)
		}
	}
	p := New(allowHandler, interceptor)
	ictx := intercept.NewContext(intercept.UserInput)
	result, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Error("expected interceptor to be called")
	}
	if result.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result.Decision)
	}
}

func TestChainOrdering(t *testing.T) {
	// Verify that interceptors execute in the order they are provided.
	var mu sync.Mutex
	var order []string

	makeInterceptor := func(name string) Interceptor {
		return func(next Handler) Handler {
			return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
				mu.Lock()
				order = append(order, name+"-before")
				mu.Unlock()
				result, err := next(ctx, ictx)
				mu.Lock()
				order = append(order, name+"-after")
				mu.Unlock()
				return result, err
			}
		}
	}

	p := New(allowHandler,
		makeInterceptor("first"),
		makeInterceptor("second"),
		makeInterceptor("third"),
	)
	ictx := intercept.NewContext(intercept.UserInput)
	_, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	expected := []string{
		"first-before", "second-before", "third-before",
		"third-after", "second-after", "first-after",
	}
	if len(order) != len(expected) {
		t.Fatalf("expected %d ordering entries, got %d: %v", len(expected), len(order), order)
	}
	for i, e := range expected {
		if order[i] != e {
			t.Errorf("order[%d] = %q, want %q (full: %v)", i, order[i], e, order)
		}
	}
}

func TestRecoveryInterceptor(t *testing.T) {
	panicHandler := func(_ context.Context, _ *intercept.Context) (*decision.Result, error) {
		panic("something went terribly wrong")
	}
	p := New(panicHandler, RecoveryInterceptor())
	ictx := intercept.NewContext(intercept.UserInput)
	result, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("expected no error after recovery, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result after recovery")
	}
	if result.Decision != decision.Deny {
		t.Errorf("expected DENY decision after panic, got %s", result.Decision)
	}
	if result.ErrorCode != "internal_error" {
		t.Errorf("expected error code 'internal_error', got %q", result.ErrorCode)
	}
	if result.DenyReason == "" {
		t.Error("expected non-empty deny reason")
	}
}

func TestRecoveryInterceptorNopanicPassthrough(t *testing.T) {
	// When there is no panic, the recovery interceptor should be transparent.
	p := New(allowHandler, RecoveryInterceptor())
	ictx := intercept.NewContext(intercept.UserInput)
	result, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result.Decision)
	}
}

func TestTimingInterceptor(t *testing.T) {
	slowHandler := func(_ context.Context, _ *intercept.Context) (*decision.Result, error) {
		time.Sleep(10 * time.Millisecond)
		return decision.AllowResult(), nil
	}
	p := New(slowHandler, TimingInterceptor())
	ictx := intercept.NewContext(intercept.UserInput)
	result, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.LatencyNs <= 0 {
		t.Errorf("expected LatencyNs > 0, got %d", result.LatencyNs)
	}
	// Should be at least 10ms = 10_000_000 ns (give some slack).
	if result.LatencyNs < 5_000_000 {
		t.Errorf("expected LatencyNs >= 5ms, got %d ns", result.LatencyNs)
	}
}

func TestTimingInterceptorWithError(t *testing.T) {
	errHandler := func(_ context.Context, _ *intercept.Context) (*decision.Result, error) {
		return nil, errors.New("handler failed")
	}
	p := New(errHandler, TimingInterceptor())
	ictx := intercept.NewContext(intercept.UserInput)
	result, err := p.Execute(context.Background(), ictx)
	if err == nil {
		t.Fatal("expected error from handler")
	}
	// Result is nil when the handler returns nil, so LatencyNs cannot be set.
	if result != nil {
		t.Errorf("expected nil result, got %+v", result)
	}
}

func TestTracingInterceptor(t *testing.T) {
	p := New(allowHandler, TracingInterceptor())
	ictx := intercept.NewContext(intercept.UserInput)
	if ictx.RequestID != "" {
		t.Fatalf("expected empty RequestID before tracing, got %q", ictx.RequestID)
	}
	_, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ictx.RequestID == "" {
		t.Error("expected RequestID to be set by TracingInterceptor")
	}
	// Basic UUID format check: 8-4-4-4-12
	if len(ictx.RequestID) != 36 {
		t.Errorf("expected UUID-length RequestID (36 chars), got %d: %q", len(ictx.RequestID), ictx.RequestID)
	}
}

func TestTracingInterceptorPreservesExisting(t *testing.T) {
	p := New(allowHandler, TracingInterceptor())
	ictx := intercept.NewContext(intercept.UserInput)
	ictx.RequestID = "existing-id"
	_, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ictx.RequestID != "existing-id" {
		t.Errorf("expected RequestID to remain 'existing-id', got %q", ictx.RequestID)
	}
}

func TestAuditInterceptor(t *testing.T) {
	var auditedCtx *intercept.Context
	var auditedResult *decision.Result

	callback := func(ictx *intercept.Context, result *decision.Result) {
		auditedCtx = ictx
		auditedResult = result
	}

	p := New(allowHandler, AuditInterceptor(callback))
	ictx := intercept.NewContext(intercept.UserInput)
	ictx.TenantID = "tenant-1"
	result, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if auditedCtx == nil {
		t.Fatal("expected audit callback to be called with context")
	}
	if auditedCtx.TenantID != "tenant-1" {
		t.Errorf("expected audited tenant 'tenant-1', got %q", auditedCtx.TenantID)
	}
	if auditedResult != result {
		t.Error("expected audited result to be the same as returned result")
	}
}

func TestAuditInterceptorNilCallback(t *testing.T) {
	// A nil callback should not panic.
	p := New(allowHandler, AuditInterceptor(nil))
	ictx := intercept.NewContext(intercept.UserInput)
	result, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result.Decision)
	}
}

func TestFullPipelineIntegration(t *testing.T) {
	// Test all built-in interceptors together in a realistic order.
	var audited bool
	p := New(
		allowHandler,
		RecoveryInterceptor(),
		TracingInterceptor(),
		TimingInterceptor(),
		AuditInterceptor(func(_ *intercept.Context, _ *decision.Result) {
			audited = true
		}),
	)

	ictx := intercept.NewContext(intercept.LLMRequest)
	ictx.TenantID = "t-123"
	result, err := p.Execute(context.Background(), ictx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result.Decision)
	}
	if ictx.RequestID == "" {
		t.Error("expected RequestID to be set")
	}
	if result.LatencyNs <= 0 {
		t.Error("expected LatencyNs > 0")
	}
	if !audited {
		t.Error("expected audit callback to be called")
	}
}
