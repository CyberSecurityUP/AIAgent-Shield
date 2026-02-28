// Package observability provides metrics collection and Prometheus-compatible
// exposition for the AgentShield SDK.
package observability

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Metrics holds atomic counters for telemetry and observability.
type Metrics struct {
	// DecisionsTotal tracks the total number of decisions per decision type.
	DecisionsTotal map[string]*atomic.Int64

	// EvaluationDurationNs tracks cumulative evaluation duration in nanoseconds.
	EvaluationDurationNs *atomic.Int64

	// EvaluationCount tracks the total number of evaluations performed.
	EvaluationCount *atomic.Int64

	// BundleAgeSeconds tracks the age of the current bundle in seconds.
	BundleAgeSeconds *atomic.Int64

	// mu protects DecisionsTotal map from concurrent map writes.
	mu sync.RWMutex
}

// NewMetrics creates a new Metrics instance with all counters initialized to zero.
func NewMetrics() *Metrics {
	return &Metrics{
		DecisionsTotal:       make(map[string]*atomic.Int64),
		EvaluationDurationNs: &atomic.Int64{},
		EvaluationCount:      &atomic.Int64{},
		BundleAgeSeconds:     &atomic.Int64{},
	}
}

// RecordDecision increments the counter for the given decision type.
func (m *Metrics) RecordDecision(decision string) {
	m.mu.RLock()
	counter, ok := m.DecisionsTotal[decision]
	m.mu.RUnlock()

	if ok {
		counter.Add(1)
		return
	}

	// Upgrade to write lock to create a new counter.
	m.mu.Lock()
	// Double-check after acquiring write lock.
	counter, ok = m.DecisionsTotal[decision]
	if !ok {
		counter = &atomic.Int64{}
		m.DecisionsTotal[decision] = counter
	}
	m.mu.Unlock()

	counter.Add(1)
}

// RecordEvaluation records an evaluation with the given duration in nanoseconds.
func (m *Metrics) RecordEvaluation(durationNs int64) {
	m.EvaluationDurationNs.Add(durationNs)
	m.EvaluationCount.Add(1)
}

// SetBundleAge sets the current bundle age in seconds.
func (m *Metrics) SetBundleAge(seconds int64) {
	m.BundleAgeSeconds.Store(seconds)
}

// PrometheusHandler returns an http.Handler that serves metrics in
// Prometheus text exposition format.
func (m *Metrics) PrometheusHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

		var sb strings.Builder

		// Decision counters.
		sb.WriteString("# HELP agentshield_decisions_total Total number of decisions by type.\n")
		sb.WriteString("# TYPE agentshield_decisions_total counter\n")

		m.mu.RLock()
		// Sort keys for deterministic output.
		decisions := make([]string, 0, len(m.DecisionsTotal))
		for k := range m.DecisionsTotal {
			decisions = append(decisions, k)
		}
		sort.Strings(decisions)

		for _, decision := range decisions {
			counter := m.DecisionsTotal[decision]
			sb.WriteString(fmt.Sprintf("agentshield_decisions_total{decision=%q} %d\n", decision, counter.Load()))
		}
		m.mu.RUnlock()

		// Evaluation duration.
		sb.WriteString("# HELP agentshield_evaluation_duration_ns Cumulative evaluation duration in nanoseconds.\n")
		sb.WriteString("# TYPE agentshield_evaluation_duration_ns counter\n")
		sb.WriteString(fmt.Sprintf("agentshield_evaluation_duration_ns %d\n", m.EvaluationDurationNs.Load()))

		// Evaluation count.
		sb.WriteString("# HELP agentshield_evaluation_count Total number of evaluations.\n")
		sb.WriteString("# TYPE agentshield_evaluation_count counter\n")
		sb.WriteString(fmt.Sprintf("agentshield_evaluation_count %d\n", m.EvaluationCount.Load()))

		// Bundle age.
		sb.WriteString("# HELP agentshield_bundle_age_seconds Age of the current policy bundle in seconds.\n")
		sb.WriteString("# TYPE agentshield_bundle_age_seconds gauge\n")
		sb.WriteString(fmt.Sprintf("agentshield_bundle_age_seconds %d\n", m.BundleAgeSeconds.Load()))

		w.Write([]byte(sb.String()))
	})
}
