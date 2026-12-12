package proxypool

import (
	"math"
	"testing"
	"time"
)

// The health counters are stored in 32-bit columns. One that had reached
// the column's limit used to grow past it on the next report, the save
// failed, and from then on no report of that pool was stored: the pool kept
// showing its last health while every job reported the proxy down.
func TestHealthCountersNeverLeaveTheirColumn(t *testing.T) {
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	fits := func(t *testing.T, h Health) {
		t.Helper()
		for name, v := range map[string]int{
			"consecutive_failures": h.ConsecutiveFailures,
			"probation_ok":         h.ProbationOK,
			"quarantine_count":     h.QuarantineCount,
		} {
			if v < 0 || v > math.MaxInt32 {
				t.Fatalf("%s = %d does not fit a 32-bit column", name, v)
			}
		}
		if h.HandshakeMsP95 != nil && (*h.HandshakeMsP95 < 0 || *h.HandshakeMsP95 > math.MaxInt32) {
			t.Fatalf("handshake_ms_p95 = %d does not fit a 32-bit column", *h.HandshakeMsP95)
		}
	}

	t.Run("failures in a row stop at the limit and the report still counts", func(t *testing.T) {
		h := NewHealth(now)
		h.State, h.Score, h.ConsecutiveFailures = StateHealthy, 1, math.MaxInt32
		h.Apply(Signal{ProxyDown: 3, LastError: "connection refused"}, now)
		fits(t, h)
		if h.State != StateQuarantined || h.FailTotal != 3 || h.LastFailureAt == nil {
			t.Fatalf("the failed report was not folded in: %+v", h)
		}
	})

	t.Run("a clean report clears the failures as before", func(t *testing.T) {
		h := NewHealth(now)
		h.ConsecutiveFailures = math.MaxInt32
		h.Apply(Signal{OK: 5}, now)
		fits(t, h)
		if h.ConsecutiveFailures != 0 {
			t.Fatalf("consecutive failures = %d, want 0", h.ConsecutiveFailures)
		}
	})

	t.Run("quarantines stop at the limit and keep the longest back-off", func(t *testing.T) {
		h := NewHealth(now)
		h.QuarantineCount = math.MaxInt32
		h.Apply(Signal{ProxyAuth: 1, LastError: "407"}, now)
		fits(t, h)
		if h.State != StateQuarantined || h.QuarantinedUntil == nil || !h.QuarantinedUntil.Equal(now.Add(quarantineMax)) {
			t.Fatalf("want the longest back-off, got %+v", h)
		}
	})

	t.Run("clean connections in a long probation stop at the limit", func(t *testing.T) {
		h := NewHealth(now)
		// A slow endpoint stays in probation: its score never reaches healthy.
		slow := 600_000
		h.HandshakeMsP95, h.SuccessEWMA, h.ProbationOK = &slow, 0.6, math.MaxInt32-10
		h.Apply(Signal{OK: 1_000_000, HandshakeMsP95: math.MaxInt64}, now)
		fits(t, h)
		if h.ProbationOK != math.MaxInt32 {
			t.Fatalf("probation_ok = %d, want the limit", h.ProbationOK)
		}
	})

	t.Run("many reports in a row never overflow", func(t *testing.T) {
		h := NewHealth(now)
		h.ConsecutiveFailures, h.QuarantineCount = math.MaxInt32-2, math.MaxInt32-2
		for i := range 8 {
			h.Apply(Signal{ProxyDown: 1_000_000, ProxyAuth: 1}, now.Add(time.Duration(i)*3*time.Hour))
			fits(t, h)
		}
	})
}
