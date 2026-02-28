package observability

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestRecordDecision_Increments verifies that decision counters increment correctly.
func TestRecordDecision_Increments(t *testing.T) {
	m := NewMetrics()

	m.RecordDecision("allow")
	m.RecordDecision("allow")
	m.RecordDecision("block")
	m.RecordDecision("allow")
	m.RecordDecision("block")

	m.mu.RLock()
	defer m.mu.RUnlock()

	allowCount := m.DecisionsTotal["allow"].Load()
	if allowCount != 3 {
		t.Errorf("expected allow=3, got %d", allowCount)
	}

	blockCount := m.DecisionsTotal["block"].Load()
	if blockCount != 2 {
		t.Errorf("expected block=2, got %d", blockCount)
	}
}

// TestRecordDecision_ConcurrentAccess verifies that concurrent calls to
// RecordDecision are safe and produce correct totals.
func TestRecordDecision_ConcurrentAccess(t *testing.T) {
	m := NewMetrics()

	var wg sync.WaitGroup
	perGoroutine := 1000
	goroutines := 10

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perGoroutine; j++ {
				m.RecordDecision("allow")
			}
		}()
	}

	wg.Wait()

	m.mu.RLock()
	defer m.mu.RUnlock()

	expected := int64(goroutines * perGoroutine)
	got := m.DecisionsTotal["allow"].Load()
	if got != expected {
		t.Errorf("expected allow=%d, got %d", expected, got)
	}
}

// TestRecordEvaluation verifies that evaluation counters increment correctly.
func TestRecordEvaluation(t *testing.T) {
	m := NewMetrics()

	m.RecordEvaluation(1000)
	m.RecordEvaluation(2000)
	m.RecordEvaluation(500)

	if m.EvaluationCount.Load() != 3 {
		t.Errorf("expected EvaluationCount=3, got %d", m.EvaluationCount.Load())
	}

	if m.EvaluationDurationNs.Load() != 3500 {
		t.Errorf("expected EvaluationDurationNs=3500, got %d", m.EvaluationDurationNs.Load())
	}
}

// TestSetBundleAge verifies that bundle age is set correctly.
func TestSetBundleAge(t *testing.T) {
	m := NewMetrics()

	m.SetBundleAge(120)
	if m.BundleAgeSeconds.Load() != 120 {
		t.Errorf("expected BundleAgeSeconds=120, got %d", m.BundleAgeSeconds.Load())
	}

	// Setting again overwrites.
	m.SetBundleAge(300)
	if m.BundleAgeSeconds.Load() != 300 {
		t.Errorf("expected BundleAgeSeconds=300, got %d", m.BundleAgeSeconds.Load())
	}
}

// TestPrometheusHandler verifies the Prometheus text exposition format.
func TestPrometheusHandler(t *testing.T) {
	m := NewMetrics()

	m.RecordDecision("allow")
	m.RecordDecision("allow")
	m.RecordDecision("block")
	m.RecordEvaluation(5000)
	m.RecordEvaluation(3000)
	m.SetBundleAge(60)

	handler := m.PrometheusHandler()

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}

	body := w.Body.String()

	// Check content type.
	contentType := resp.Header.Get("Content-Type")
	if !strings.Contains(contentType, "text/plain") {
		t.Errorf("expected text/plain content type, got %s", contentType)
	}

	// Check for expected metric lines.
	expectations := []string{
		`agentshield_decisions_total{decision="allow"} 2`,
		`agentshield_decisions_total{decision="block"} 1`,
		`agentshield_evaluation_duration_ns 8000`,
		`agentshield_evaluation_count 2`,
		`agentshield_bundle_age_seconds 60`,
	}

	for _, expected := range expectations {
		if !strings.Contains(body, expected) {
			t.Errorf("expected Prometheus output to contain %q, got:\n%s", expected, body)
		}
	}

	// Check for HELP and TYPE annotations.
	if !strings.Contains(body, "# HELP agentshield_decisions_total") {
		t.Error("missing HELP annotation for decisions_total")
	}
	if !strings.Contains(body, "# TYPE agentshield_decisions_total counter") {
		t.Error("missing TYPE annotation for decisions_total")
	}
}

// TestNewMetrics_Initialized verifies that all counters start at zero.
func TestNewMetrics_Initialized(t *testing.T) {
	m := NewMetrics()

	if m.EvaluationCount.Load() != 0 {
		t.Errorf("expected EvaluationCount=0, got %d", m.EvaluationCount.Load())
	}
	if m.EvaluationDurationNs.Load() != 0 {
		t.Errorf("expected EvaluationDurationNs=0, got %d", m.EvaluationDurationNs.Load())
	}
	if m.BundleAgeSeconds.Load() != 0 {
		t.Errorf("expected BundleAgeSeconds=0, got %d", m.BundleAgeSeconds.Load())
	}
	if len(m.DecisionsTotal) != 0 {
		t.Errorf("expected empty DecisionsTotal, got %d entries", len(m.DecisionsTotal))
	}
}
