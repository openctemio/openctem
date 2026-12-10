package shared

import "math"

// Rates (success rate, detection rate, pass rate) are stored and returned as a
// fraction in 0..1, never as a percentage; the web multiplies by 100 once, when
// it formats the value. These helpers are the one way to derive such a rate, so
// a counter that drifted (more successes than runs, a negative count) can never
// produce a value outside 0..1.

// ClampRate returns x limited to 0..1. NaN is 0.
func ClampRate(x float64) float64 {
	if math.IsNaN(x) {
		return 0
	}
	return math.Min(math.Max(x, 0), 1)
}

// RateOf returns part/total as a fraction in 0..1, or 0 when total is not
// positive.
func RateOf(part, total int) float64 {
	if total <= 0 {
		return 0
	}
	return ClampRate(float64(part) / float64(total))
}

// RunningMean returns the mean of n samples, given the mean of the first n-1
// samples and the n-th sample. Both inputs are clamped to 0..1 first, so the
// result stays in 0..1 even when the stored mean is out of range. n below 1 is
// treated as 1 (the sample alone).
func RunningMean(prevMean float64, n int, sample float64) float64 {
	sample = ClampRate(sample)
	if n <= 1 {
		return sample
	}
	prev := ClampRate(prevMean)
	return ClampRate(prev + (sample-prev)/float64(n))
}
