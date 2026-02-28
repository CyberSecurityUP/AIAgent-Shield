// Package detection anomaly provides statistical anomaly detection for
// identifying unusual patterns in agent traffic. It tracks rolling windows
// of request rates, decision distributions, and content characteristics.
package detection

import (
	"math"
	"sync"
	"time"
)

// AnomalyDetector uses statistical models (z-score with exponential weighted
// moving average) to detect unusual traffic patterns.
type AnomalyDetector struct {
	mu sync.Mutex

	// Configuration.
	windowSize    int     // Number of observations in the rolling window.
	zThreshold    float64 // Z-score threshold for anomaly flagging.
	decayFactor   float64 // EWMA decay factor (0 < alpha <= 1).
	minObservations int   // Minimum observations before flagging anomalies.

	// Per-metric state.
	metrics map[string]*metricState
}

type metricState struct {
	ewma     float64   // Exponential weighted moving average.
	ewmVar   float64   // Exponential weighted moving variance.
	count    int       // Total observations.
	lastSeen time.Time // Last observation time.
}

// AnomalyResult describes an anomaly detection outcome.
type AnomalyResult struct {
	IsAnomaly  bool    `json:"is_anomaly"`
	MetricName string  `json:"metric_name"`
	Value      float64 `json:"value"`
	Expected   float64 `json:"expected"`
	ZScore     float64 `json:"z_score"`
	Threshold  float64 `json:"threshold"`
}

// AnomalyOption configures an AnomalyDetector.
type AnomalyOption func(*AnomalyDetector)

// WithZThreshold sets the z-score threshold (default 3.0).
func WithZThreshold(z float64) AnomalyOption {
	return func(d *AnomalyDetector) { d.zThreshold = z }
}

// WithDecayFactor sets the EWMA decay factor (default 0.1).
func WithDecayFactor(alpha float64) AnomalyOption {
	return func(d *AnomalyDetector) { d.decayFactor = alpha }
}

// WithMinObservations sets the minimum observations before flagging (default 20).
func WithMinObservations(n int) AnomalyOption {
	return func(d *AnomalyDetector) { d.minObservations = n }
}

// NewAnomalyDetector creates a new detector with the given options.
func NewAnomalyDetector(opts ...AnomalyOption) *AnomalyDetector {
	d := &AnomalyDetector{
		windowSize:      100,
		zThreshold:      3.0,
		decayFactor:     0.1,
		minObservations: 20,
		metrics:         make(map[string]*metricState),
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// Observe records a new value for the named metric and returns whether
// it is anomalous. The detector uses EWMA to track the expected value
// and EWMA variance for the standard deviation estimate.
func (d *AnomalyDetector) Observe(metric string, value float64) AnomalyResult {
	d.mu.Lock()
	defer d.mu.Unlock()

	state, ok := d.metrics[metric]
	if !ok {
		state = &metricState{
			ewma:   value,
			ewmVar: 0,
		}
		d.metrics[metric] = state
	}

	state.count++
	state.lastSeen = time.Now()

	alpha := d.decayFactor

	// Update EWMA and EWMA variance.
	diff := value - state.ewma
	state.ewma = state.ewma + alpha*diff
	state.ewmVar = (1 - alpha) * (state.ewmVar + alpha*diff*diff)

	// Compute z-score.
	stdDev := math.Sqrt(state.ewmVar)
	var zScore float64
	if stdDev > 0 {
		zScore = math.Abs(diff) / stdDev
	}

	isAnomaly := state.count >= d.minObservations && zScore > d.zThreshold

	return AnomalyResult{
		IsAnomaly:  isAnomaly,
		MetricName: metric,
		Value:      value,
		Expected:   state.ewma,
		ZScore:     zScore,
		Threshold:  d.zThreshold,
	}
}

// ObserveRate is a convenience method for tracking event rates. It computes
// the rate as events/second since the last observation of this metric.
func (d *AnomalyDetector) ObserveRate(metric string, events int) AnomalyResult {
	d.mu.Lock()
	state, ok := d.metrics[metric]
	var elapsed time.Duration
	if ok && !state.lastSeen.IsZero() {
		elapsed = time.Since(state.lastSeen)
	}
	d.mu.Unlock()

	if elapsed <= 0 {
		elapsed = time.Second
	}

	rate := float64(events) / elapsed.Seconds()
	return d.Observe(metric, rate)
}

// Reset clears all state for the given metric.
func (d *AnomalyDetector) Reset(metric string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.metrics, metric)
}

// ResetAll clears all metric state.
func (d *AnomalyDetector) ResetAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.metrics = make(map[string]*metricState)
}

// MetricNames returns all tracked metric names.
func (d *AnomalyDetector) MetricNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	names := make([]string, 0, len(d.metrics))
	for k := range d.metrics {
		names = append(names, k)
	}
	return names
}
