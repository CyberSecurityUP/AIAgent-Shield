package pipeline

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// streamAllowHandler is a core handler that allows every chunk unchanged.
func streamAllowHandler(_ context.Context, _ *intercept.Context, chunk StreamChunk) (*decision.Result, []byte, error) {
	return decision.AllowResult(), chunk.Data, nil
}

func TestStreamPipeline_BasicPassthrough(t *testing.T) {
	sp := NewStreamPipeline(streamAllowHandler)
	ictx := intercept.NewContext(intercept.LLMResponse)
	chunk := StreamChunk{
		Data:  []byte("hello world"),
		Index: 0,
		Final: false,
	}

	result, data, err := sp.ProcessChunk(context.Background(), ictx, chunk)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result.Decision)
	}
	if !bytes.Equal(data, []byte("hello world")) {
		t.Errorf("expected chunk data to pass through unchanged, got %q", data)
	}
}

func TestStreamPipeline_InterceptorWrapping(t *testing.T) {
	var called bool
	interceptor := func(next StreamHandler) StreamHandler {
		return func(ctx context.Context, ictx *intercept.Context, chunk StreamChunk) (*decision.Result, []byte, error) {
			called = true
			return next(ctx, ictx, chunk)
		}
	}

	sp := NewStreamPipeline(streamAllowHandler, interceptor)
	ictx := intercept.NewContext(intercept.LLMResponse)
	chunk := StreamChunk{Data: []byte("test"), Index: 0, Final: true}

	result, data, err := sp.ProcessChunk(context.Background(), ictx, chunk)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Error("expected interceptor to be called")
	}
	if result.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result.Decision)
	}
	if !bytes.Equal(data, []byte("test")) {
		t.Errorf("expected data to pass through, got %q", data)
	}
}

func TestStreamPipeline_ChunkModification(t *testing.T) {
	// Interceptor that uppercases the chunk data.
	upperInterceptor := func(next StreamHandler) StreamHandler {
		return func(ctx context.Context, ictx *intercept.Context, chunk StreamChunk) (*decision.Result, []byte, error) {
			modified := bytes.ToUpper(chunk.Data)
			chunk.Data = modified
			result, _, err := next(ctx, ictx, chunk)
			return result, modified, err
		}
	}

	sp := NewStreamPipeline(streamAllowHandler, upperInterceptor)
	ictx := intercept.NewContext(intercept.LLMResponse)
	chunk := StreamChunk{Data: []byte("hello"), Index: 0, Final: false}

	result, data, err := sp.ProcessChunk(context.Background(), ictx, chunk)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result.Decision)
	}
	if !bytes.Equal(data, []byte("HELLO")) {
		t.Errorf("expected uppercased data, got %q", data)
	}
}

func TestStreamPipeline_InterceptorDeniesChunk(t *testing.T) {
	denyInterceptor := func(next StreamHandler) StreamHandler {
		return func(ctx context.Context, ictx *intercept.Context, chunk StreamChunk) (*decision.Result, []byte, error) {
			if bytes.Contains(chunk.Data, []byte("secret")) {
				return decision.DenyResult("stream_blocked", "sensitive content in chunk"), nil, nil
			}
			return next(ctx, ictx, chunk)
		}
	}

	sp := NewStreamPipeline(streamAllowHandler, denyInterceptor)
	ictx := intercept.NewContext(intercept.LLMResponse)

	// Should be denied.
	chunk := StreamChunk{Data: []byte("this is a secret message"), Index: 0, Final: false}
	result, data, err := sp.ProcessChunk(context.Background(), ictx, chunk)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Decision != decision.Deny {
		t.Errorf("expected DENY, got %s", result.Decision)
	}
	if data != nil {
		t.Errorf("expected nil data on deny, got %q", data)
	}

	// Should be allowed.
	chunk2 := StreamChunk{Data: []byte("this is fine"), Index: 1, Final: true}
	result2, data2, err := sp.ProcessChunk(context.Background(), ictx, chunk2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result2.Decision != decision.Allow {
		t.Errorf("expected ALLOW, got %s", result2.Decision)
	}
	if !bytes.Equal(data2, []byte("this is fine")) {
		t.Errorf("expected passthrough data, got %q", data2)
	}
}

func TestStreamPipeline_ChainOrdering(t *testing.T) {
	var mu sync.Mutex
	var order []string

	makeInterceptor := func(name string) StreamInterceptor {
		return func(next StreamHandler) StreamHandler {
			return func(ctx context.Context, ictx *intercept.Context, chunk StreamChunk) (*decision.Result, []byte, error) {
				mu.Lock()
				order = append(order, name+"-before")
				mu.Unlock()
				result, data, err := next(ctx, ictx, chunk)
				mu.Lock()
				order = append(order, name+"-after")
				mu.Unlock()
				return result, data, err
			}
		}
	}

	sp := NewStreamPipeline(streamAllowHandler,
		makeInterceptor("first"),
		makeInterceptor("second"),
		makeInterceptor("third"),
	)
	ictx := intercept.NewContext(intercept.LLMResponse)
	chunk := StreamChunk{Data: []byte("x"), Index: 0, Final: true}

	_, _, err := sp.ProcessChunk(context.Background(), ictx, chunk)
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

func TestStreamPipeline_CoreHandlerError(t *testing.T) {
	errHandler := func(_ context.Context, _ *intercept.Context, _ StreamChunk) (*decision.Result, []byte, error) {
		return nil, nil, errors.New("stream handler failed")
	}

	sp := NewStreamPipeline(errHandler)
	ictx := intercept.NewContext(intercept.LLMResponse)
	chunk := StreamChunk{Data: []byte("test"), Index: 0, Final: false}

	result, data, err := sp.ProcessChunk(context.Background(), ictx, chunk)
	if err == nil {
		t.Fatal("expected error from core handler")
	}
	if result != nil {
		t.Errorf("expected nil result on error, got %+v", result)
	}
	if data != nil {
		t.Errorf("expected nil data on error, got %q", data)
	}
}

func TestStreamPipeline_FinalChunkFlag(t *testing.T) {
	var seenFinal bool
	finalDetector := func(next StreamHandler) StreamHandler {
		return func(ctx context.Context, ictx *intercept.Context, chunk StreamChunk) (*decision.Result, []byte, error) {
			if chunk.Final {
				seenFinal = true
			}
			return next(ctx, ictx, chunk)
		}
	}

	sp := NewStreamPipeline(streamAllowHandler, finalDetector)
	ictx := intercept.NewContext(intercept.LLMResponse)

	// Non-final chunk.
	chunk1 := StreamChunk{Data: []byte("part1"), Index: 0, Final: false}
	_, _, err := sp.ProcessChunk(context.Background(), ictx, chunk1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if seenFinal {
		t.Error("expected seenFinal to be false after non-final chunk")
	}

	// Final chunk.
	chunk2 := StreamChunk{Data: []byte("part2"), Index: 1, Final: true}
	_, _, err = sp.ProcessChunk(context.Background(), ictx, chunk2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !seenFinal {
		t.Error("expected seenFinal to be true after final chunk")
	}
}

func TestStreamPipeline_EmptyInterceptors(t *testing.T) {
	sp := NewStreamPipeline(streamAllowHandler)
	ictx := intercept.NewContext(intercept.LLMResponse)

	for i := 0; i < 5; i++ {
		chunk := StreamChunk{Data: []byte("chunk"), Index: i, Final: i == 4}
		result, data, err := sp.ProcessChunk(context.Background(), ictx, chunk)
		if err != nil {
			t.Fatalf("chunk %d: unexpected error: %v", i, err)
		}
		if result.Decision != decision.Allow {
			t.Errorf("chunk %d: expected ALLOW, got %s", i, result.Decision)
		}
		if !bytes.Equal(data, []byte("chunk")) {
			t.Errorf("chunk %d: expected 'chunk', got %q", i, data)
		}
	}
}
