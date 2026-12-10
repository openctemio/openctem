package shared

import (
	"math"
	"testing"
)

func TestClampRate(t *testing.T) {
	cases := map[float64]float64{-0.5: 0, 0: 0, 0.42: 0.42, 1: 1, 1.7: 1, 170: 1, math.NaN(): 0, math.Inf(1): 1, math.Inf(-1): 0}
	for in, want := range cases {
		if got := ClampRate(in); got != want {
			t.Errorf("ClampRate(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestRateOf(t *testing.T) {
	cases := []struct {
		part, total int
		want        float64
	}{
		{0, 0, 0},
		{5, 0, 0},
		{3, -1, 0},
		{1, 4, 0.25},
		{4, 4, 1},
		{171, 100, 1}, // a drifted counter never yields more than 100 %
		{-2, 10, 0},
	}
	for _, c := range cases {
		if got := RateOf(c.part, c.total); got != c.want {
			t.Errorf("RateOf(%d, %d) = %v, want %v", c.part, c.total, got, c.want)
		}
	}
}

func TestRunningMean(t *testing.T) {
	// The mean of the samples 1, 0, 0.5, 1 computed one at a time.
	samples := []float64{1, 0, 0.5, 1}
	mean := 0.0
	for i, s := range samples {
		mean = RunningMean(mean, i+1, s)
	}
	if math.Abs(mean-0.625) > 1e-9 {
		t.Fatalf("running mean = %v, want 0.625", mean)
	}
	if got := RunningMean(0.9, 0, 0.2); got != 0.2 {
		t.Errorf("n<1 must return the sample, got %v", got)
	}
	if got := RunningMean(170, 2, 1); got != 1 {
		t.Errorf("an out-of-range stored mean must be clamped first, got %v", got)
	}
	if got := RunningMean(0.5, 3, 5); got < 0 || got > 1 {
		t.Errorf("result out of 0..1: %v", got)
	}
}
