package clock

import (
	"testing"
	"time"
)

func TestRealClockReturnsCurrentTime(t *testing.T) {
	c := RealClock{}
	before := time.Now()
	got := c.Now()
	after := time.Now()

	if got.Before(before) || got.After(after) {
		t.Errorf("RealClock.Now() = %v, want between %v and %v", got, before, after)
	}
}

func TestMockClockReturnsFixedTime(t *testing.T) {
	fixed := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	mc := NewMockClock(fixed)

	got := mc.Now()
	if !got.Equal(fixed) {
		t.Errorf("MockClock.Now() = %v, want %v", got, fixed)
	}

	// Calling Now again should return the same time.
	got2 := mc.Now()
	if !got2.Equal(fixed) {
		t.Errorf("MockClock.Now() second call = %v, want %v", got2, fixed)
	}
}

func TestMockClockAdvance(t *testing.T) {
	fixed := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	mc := NewMockClock(fixed)

	mc.Advance(5 * time.Minute)
	expected := fixed.Add(5 * time.Minute)
	got := mc.Now()
	if !got.Equal(expected) {
		t.Errorf("after Advance(5m) got %v, want %v", got, expected)
	}

	mc.Advance(2 * time.Hour)
	expected = expected.Add(2 * time.Hour)
	got = mc.Now()
	if !got.Equal(expected) {
		t.Errorf("after second Advance(2h) got %v, want %v", got, expected)
	}
}

func TestMockClockAdvanceNegative(t *testing.T) {
	fixed := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	mc := NewMockClock(fixed)

	mc.Advance(-30 * time.Minute)
	expected := fixed.Add(-30 * time.Minute)
	got := mc.Now()
	if !got.Equal(expected) {
		t.Errorf("after negative Advance got %v, want %v", got, expected)
	}
}

func TestClockInterfaceCompliance(t *testing.T) {
	// Verify both types implement Clock interface.
	var _ Clock = RealClock{}
	var _ Clock = &MockClock{}
}
