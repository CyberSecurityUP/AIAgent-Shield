// Package webhook provides a notification system for dispatching events
// (such as DENY decisions) to external HTTP endpoints. Notifications are
// sent asynchronously via a buffered channel and support configurable retry.
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/agentshield/agentshield/pkg/decision"
)

// Event is a webhook notification payload.
type Event struct {
	EventType   string            `json:"event_type"`
	Timestamp   time.Time         `json:"timestamp"`
	TenantID    string            `json:"tenant_id,omitempty"`
	SessionID   string            `json:"session_id,omitempty"`
	Decision    string            `json:"decision"`
	DenyReason  string            `json:"deny_reason,omitempty"`
	ErrorCode   string            `json:"error_code,omitempty"`
	FiredRules  []string          `json:"fired_rules,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// Endpoint is a configured webhook destination.
type Endpoint struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Secret  string            `json:"-"` // HMAC secret for signing payloads.
	Events  []string          `json:"events,omitempty"` // Filter: only send matching event types.
}

// Config controls webhook dispatcher behaviour.
type Config struct {
	BufferSize int           // Channel buffer size (default 1000).
	MaxRetries int           // Number of retry attempts (default 3).
	RetryDelay time.Duration // Delay between retries (default 1s, exponential backoff).
	Timeout    time.Duration // HTTP request timeout (default 10s).
	Logger     *slog.Logger
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		BufferSize: 1000,
		MaxRetries: 3,
		RetryDelay: time.Second,
		Timeout:    10 * time.Second,
	}
}

// Dispatcher sends webhook events to configured endpoints.
type Dispatcher struct {
	endpoints []*Endpoint
	cfg       *Config
	logger    *slog.Logger
	client    *http.Client
	eventCh   chan *Event
	wg        sync.WaitGroup
	stopOnce  sync.Once
	stopCh    chan struct{}
}

// NewDispatcher creates a new webhook Dispatcher. Call Start() to begin processing.
func NewDispatcher(endpoints []*Endpoint, cfg *Config) *Dispatcher {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = 1000
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}
	if cfg.RetryDelay <= 0 {
		cfg.RetryDelay = time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Dispatcher{
		endpoints: endpoints,
		cfg:       cfg,
		logger:    logger,
		client:    &http.Client{Timeout: cfg.Timeout},
		eventCh:   make(chan *Event, cfg.BufferSize),
		stopCh:    make(chan struct{}),
	}
}

// Start begins the background event processing goroutine.
func (d *Dispatcher) Start() {
	d.wg.Add(1)
	go d.run()
}

// Stop gracefully stops the dispatcher and waits for pending events.
func (d *Dispatcher) Stop() {
	d.stopOnce.Do(func() {
		close(d.stopCh)
	})
	d.wg.Wait()
}

// Notify enqueues a webhook event for asynchronous delivery. Returns false
// if the buffer is full and the event was dropped.
func (d *Dispatcher) Notify(event *Event) bool {
	select {
	case d.eventCh <- event:
		return true
	default:
		d.logger.Warn("webhook buffer full, dropping event",
			"event_type", event.EventType,
			"decision", event.Decision,
		)
		return false
	}
}

// NotifyDeny is a convenience for sending DENY decision notifications.
func (d *Dispatcher) NotifyDeny(tenantID, sessionID, denyReason, errorCode string, firedRules []decision.FiredRule) {
	ruleIDs := make([]string, len(firedRules))
	for i, fr := range firedRules {
		ruleIDs[i] = fr.PlaybookID
	}

	d.Notify(&Event{
		EventType:  "decision.deny",
		Timestamp:  time.Now().UTC(),
		TenantID:   tenantID,
		SessionID:  sessionID,
		Decision:   "DENY",
		DenyReason: denyReason,
		ErrorCode:  errorCode,
		FiredRules: ruleIDs,
	})
}

func (d *Dispatcher) run() {
	defer d.wg.Done()

	for {
		select {
		case event := <-d.eventCh:
			d.dispatch(event)
		case <-d.stopCh:
			// Drain remaining events.
			for {
				select {
				case event := <-d.eventCh:
					d.dispatch(event)
				default:
					return
				}
			}
		}
	}
}

func (d *Dispatcher) dispatch(event *Event) {
	payload, err := json.Marshal(event)
	if err != nil {
		d.logger.Error("failed to marshal webhook event", "error", err)
		return
	}

	for _, ep := range d.endpoints {
		if !d.shouldSend(ep, event) {
			continue
		}

		d.sendWithRetry(ep, payload)
	}
}

func (d *Dispatcher) shouldSend(ep *Endpoint, event *Event) bool {
	if len(ep.Events) == 0 {
		return true
	}
	for _, allowed := range ep.Events {
		if allowed == event.EventType {
			return true
		}
	}
	return false
}

func (d *Dispatcher) sendWithRetry(ep *Endpoint, payload []byte) {
	var lastErr error

	for attempt := 0; attempt <= d.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			delay := d.cfg.RetryDelay * time.Duration(1<<(attempt-1))
			time.Sleep(delay)
		}

		err := d.sendOnce(ep, payload)
		if err == nil {
			return
		}
		lastErr = err
		d.logger.Warn("webhook delivery failed",
			"url", ep.URL,
			"attempt", attempt+1,
			"error", err,
		)
	}

	d.logger.Error("webhook delivery exhausted all retries",
		"url", ep.URL,
		"error", lastErr,
	)
}

func (d *Dispatcher) sendOnce(ep *Endpoint, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), d.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.URL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AgentShield-Webhook/1.0")
	for k, v := range ep.Headers {
		req.Header.Set(k, v)
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	return fmt.Errorf("unexpected status code: %d", resp.StatusCode)
}
