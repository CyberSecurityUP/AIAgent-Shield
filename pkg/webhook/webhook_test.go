package webhook

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentshield/agentshield/pkg/decision"
)

func TestDispatcher_DeliverEvent(t *testing.T) {
	var received atomic.Int32
	var mu sync.Mutex
	var lastBody Event

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		mu.Lock()
		json.NewDecoder(r.Body).Decode(&lastBody)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher([]*Endpoint{{URL: srv.URL}}, &Config{
		BufferSize: 10,
		MaxRetries: 0,
		Timeout:    5 * time.Second,
	})
	d.Start()

	d.Notify(&Event{
		EventType: "decision.deny",
		Decision:  "DENY",
		Timestamp: time.Now().UTC(),
	})

	// Allow time for async delivery.
	time.Sleep(200 * time.Millisecond)
	d.Stop()

	if received.Load() != 1 {
		t.Errorf("expected 1 delivery, got %d", received.Load())
	}

	mu.Lock()
	if lastBody.EventType != "decision.deny" {
		t.Errorf("expected event_type 'decision.deny', got %q", lastBody.EventType)
	}
	mu.Unlock()
}

func TestDispatcher_EventFiltering(t *testing.T) {
	var received atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher([]*Endpoint{{
		URL:    srv.URL,
		Events: []string{"decision.deny"}, // Only DENY events.
	}}, &Config{
		BufferSize: 10,
		MaxRetries: 0,
		Timeout:    5 * time.Second,
	})
	d.Start()

	// Send ALLOW event (should be filtered).
	d.Notify(&Event{EventType: "decision.allow", Decision: "ALLOW"})
	// Send DENY event (should be delivered).
	d.Notify(&Event{EventType: "decision.deny", Decision: "DENY"})

	time.Sleep(200 * time.Millisecond)
	d.Stop()

	if received.Load() != 1 {
		t.Errorf("expected 1 delivery (filtered), got %d", received.Load())
	}
}

func TestDispatcher_RetryOnFailure(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher([]*Endpoint{{URL: srv.URL}}, &Config{
		BufferSize: 10,
		MaxRetries: 3,
		RetryDelay: 10 * time.Millisecond,
		Timeout:    5 * time.Second,
	})
	d.Start()

	d.Notify(&Event{EventType: "test", Decision: "DENY"})

	time.Sleep(500 * time.Millisecond)
	d.Stop()

	if attempts.Load() < 3 {
		t.Errorf("expected at least 3 attempts (retries), got %d", attempts.Load())
	}
}

func TestDispatcher_BufferFull(t *testing.T) {
	d := NewDispatcher([]*Endpoint{{URL: "http://unreachable.invalid"}}, &Config{
		BufferSize: 2,
		MaxRetries: 0,
		Timeout:    time.Millisecond,
	})
	// Don't start — channel will fill up.

	ok1 := d.Notify(&Event{EventType: "a"})
	ok2 := d.Notify(&Event{EventType: "b"})
	ok3 := d.Notify(&Event{EventType: "c"}) // Should be dropped.

	if !ok1 || !ok2 {
		t.Error("expected first 2 events to be accepted")
	}
	if ok3 {
		t.Error("expected 3rd event to be dropped (buffer full)")
	}
}

func TestDispatcher_NotifyDeny(t *testing.T) {
	var received atomic.Int32
	var mu sync.Mutex
	var lastBody Event

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		mu.Lock()
		json.NewDecoder(r.Body).Decode(&lastBody)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher([]*Endpoint{{URL: srv.URL}}, &Config{
		BufferSize: 10,
		MaxRetries: 0,
		Timeout:    5 * time.Second,
	})
	d.Start()

	d.NotifyDeny("tenant-1", "session-abc", "prompt injection detected", "prompt_injection", []decision.FiredRule{
		{PlaybookID: "pi-001"},
		{PlaybookID: "pi-002"},
	})

	time.Sleep(200 * time.Millisecond)
	d.Stop()

	mu.Lock()
	defer mu.Unlock()

	if lastBody.TenantID != "tenant-1" {
		t.Errorf("expected tenant_id 'tenant-1', got %q", lastBody.TenantID)
	}
	if len(lastBody.FiredRules) != 2 {
		t.Errorf("expected 2 fired rules, got %d", len(lastBody.FiredRules))
	}
	if lastBody.Decision != "DENY" {
		t.Errorf("expected decision 'DENY', got %q", lastBody.Decision)
	}
}

func TestDispatcher_MultipleEndpoints(t *testing.T) {
	var count1, count2 atomic.Int32

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count1.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count2.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()

	d := NewDispatcher([]*Endpoint{
		{URL: srv1.URL},
		{URL: srv2.URL},
	}, &Config{
		BufferSize: 10,
		MaxRetries: 0,
		Timeout:    5 * time.Second,
	})
	d.Start()

	d.Notify(&Event{EventType: "test", Decision: "DENY"})

	time.Sleep(200 * time.Millisecond)
	d.Stop()

	if count1.Load() != 1 {
		t.Errorf("expected 1 delivery to endpoint 1, got %d", count1.Load())
	}
	if count2.Load() != 1 {
		t.Errorf("expected 1 delivery to endpoint 2, got %d", count2.Load())
	}
}

func TestDispatcher_CustomHeaders(t *testing.T) {
	var receivedAuth string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		receivedAuth = r.Header.Get("X-Webhook-Secret")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher([]*Endpoint{{
		URL:     srv.URL,
		Headers: map[string]string{"X-Webhook-Secret": "my-secret-123"},
	}}, &Config{
		BufferSize: 10,
		MaxRetries: 0,
		Timeout:    5 * time.Second,
	})
	d.Start()

	d.Notify(&Event{EventType: "test"})

	time.Sleep(200 * time.Millisecond)
	d.Stop()

	mu.Lock()
	if receivedAuth != "my-secret-123" {
		t.Errorf("expected custom header 'my-secret-123', got %q", receivedAuth)
	}
	mu.Unlock()
}

func TestDispatcher_StopDrainsQueue(t *testing.T) {
	var received atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher([]*Endpoint{{URL: srv.URL}}, &Config{
		BufferSize: 100,
		MaxRetries: 0,
		Timeout:    5 * time.Second,
	})
	d.Start()

	// Enqueue several events.
	for i := 0; i < 5; i++ {
		d.Notify(&Event{EventType: "test"})
	}

	// Stop should drain all.
	d.Stop()

	if received.Load() != 5 {
		t.Errorf("expected 5 deliveries after drain, got %d", received.Load())
	}
}
