package detection

import (
	"math"
	"testing"
)

func TestAnomalyDetector_NormalValues(t *testing.T) {
	d := NewAnomalyDetector(WithMinObservations(5), WithZThreshold(3.0))

	// Feed a steady stream of normal values.
	for i := 0; i < 50; i++ {
		result := d.Observe("req_rate", 100.0)
		if result.IsAnomaly {
			t.Errorf("expected no anomaly at observation %d, got z=%.2f", i, result.ZScore)
		}
	}
}

func TestAnomalyDetector_DetectsSpike(t *testing.T) {
	d := NewAnomalyDetector(WithMinObservations(10), WithZThreshold(2.5), WithDecayFactor(0.05))

	// Build baseline with stable values.
	for i := 0; i < 50; i++ {
		d.Observe("req_rate", 100.0)
	}

	// Inject a massive spike.
	result := d.Observe("req_rate", 10000.0)
	if !result.IsAnomaly {
		t.Errorf("expected anomaly for spike value, z=%.2f", result.ZScore)
	}
	if result.ZScore < 2.5 {
		t.Errorf("expected z-score > 2.5, got %.2f", result.ZScore)
	}
}

func TestAnomalyDetector_MinObservations(t *testing.T) {
	d := NewAnomalyDetector(WithMinObservations(20), WithZThreshold(1.0))

	// Even extreme values should not trigger before minObservations.
	for i := 0; i < 10; i++ {
		d.Observe("metric", 100.0)
	}
	result := d.Observe("metric", 99999.0)
	if result.IsAnomaly {
		t.Error("expected no anomaly before minObservations reached")
	}
}

func TestAnomalyDetector_DetectsDropToZero(t *testing.T) {
	d := NewAnomalyDetector(WithMinObservations(10), WithZThreshold(2.0), WithDecayFactor(0.05))

	// Build baseline.
	for i := 0; i < 50; i++ {
		d.Observe("latency", 200.0)
	}

	// Sudden drop to zero.
	result := d.Observe("latency", 0.0)
	if !result.IsAnomaly {
		t.Errorf("expected anomaly for drop to zero, z=%.2f", result.ZScore)
	}
}

func TestAnomalyDetector_Reset(t *testing.T) {
	d := NewAnomalyDetector(WithMinObservations(5))

	for i := 0; i < 20; i++ {
		d.Observe("test", 100.0)
	}

	d.Reset("test")
	names := d.MetricNames()
	for _, n := range names {
		if n == "test" {
			t.Error("expected metric 'test' to be removed after reset")
		}
	}
}

func TestAnomalyDetector_ResetAll(t *testing.T) {
	d := NewAnomalyDetector()

	d.Observe("a", 1.0)
	d.Observe("b", 2.0)
	d.Observe("c", 3.0)

	d.ResetAll()
	names := d.MetricNames()
	if len(names) != 0 {
		t.Errorf("expected 0 metrics after ResetAll, got %d", len(names))
	}
}

func TestAnomalyDetector_MetricNames(t *testing.T) {
	d := NewAnomalyDetector()

	d.Observe("cpu", 50.0)
	d.Observe("memory", 70.0)
	d.Observe("disk", 30.0)

	names := d.MetricNames()
	if len(names) != 3 {
		t.Errorf("expected 3 metric names, got %d", len(names))
	}

	nameSet := make(map[string]bool)
	for _, n := range names {
		nameSet[n] = true
	}
	for _, expected := range []string{"cpu", "memory", "disk"} {
		if !nameSet[expected] {
			t.Errorf("expected metric %q in names", expected)
		}
	}
}

func TestAnomalyResult_Fields(t *testing.T) {
	d := NewAnomalyDetector(WithMinObservations(1), WithZThreshold(100.0))

	result := d.Observe("test", 42.0)

	if result.MetricName != "test" {
		t.Errorf("expected metric name 'test', got %q", result.MetricName)
	}
	if result.Value != 42.0 {
		t.Errorf("expected value 42.0, got %f", result.Value)
	}
	if result.Threshold != 100.0 {
		t.Errorf("expected threshold 100.0, got %f", result.Threshold)
	}
	if math.IsNaN(result.ZScore) {
		t.Error("z-score should not be NaN")
	}
}

func TestAnomalyDetector_GradualDrift(t *testing.T) {
	d := NewAnomalyDetector(WithMinObservations(10), WithZThreshold(3.0), WithDecayFactor(0.1))

	// Gradually increase values — EWMA should adapt and not flag.
	for i := 0; i < 100; i++ {
		value := 100.0 + float64(i)*0.5
		result := d.Observe("gradual", value)
		if result.IsAnomaly && i > 30 {
			// After the first few, gradual drift should not be anomalous.
			t.Errorf("unexpected anomaly at i=%d, value=%.1f, z=%.2f", i, value, result.ZScore)
		}
	}
}
