package qosroute

import (
	"math"
	"testing"
	"time"
)

func TestFourSoftGates(t *testing.T) {
	guard, err := NewHysteresis(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1000, 0)
	// Improvement, streak, candidate identity and a single invalid window.
	for _, score := range []float64{.4, .4, .86, .85, .85, math.NaN(), .84, .84} {
		if guard.ObserveSoft(start, "X", 1, score) {
			t.Fatal("switched on transient worsening")
		}
	}
	check := func(at time.Time, want bool) {
		t.Helper()
		for i := 1; i <= 3; i++ {
			if got := guard.ObserveSoft(at, "B", 1, .85); got != (want && i == 3) {
				t.Fatalf("elapsed=%s window=%d got=%v", at.Sub(start), i, got)
			}
		}
		if want {
			guard.RecordSwitch(at)
		}
	}
	check(start, true)
	check(start.Add(30*time.Second-time.Nanosecond), false)
	check(start.Add(30*time.Second), true)
	check(start.Add(time.Minute), true)
	check(start.Add(2*time.Minute), false)
	check(start.Add(10*time.Minute-time.Nanosecond), false)
	check(start.Add(10*time.Minute), true)
}
