package shared

import (
	"testing"
	"time"
)

func TestStampedInFuture(t *testing.T) {
	now := time.Date(2026, 12, 3, 11, 39, 0, 0, time.UTC)
	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"zero", time.Time{}, false},
		{"past", now.Add(-time.Hour), false},
		{"now", now, false},
		{"replica skew", now.Add(30 * time.Second), false},
		{"at the tolerance", now.Add(ClockTolerance), false},
		{"clock jump", now.Add(2*time.Hour + 17*time.Minute), true},
		{"other zone, same instant", now.In(time.FixedZone("ICT", 7*3600)), false},
	}
	for _, c := range cases {
		if got := StampedInFuture(c.at, now); got != c.want {
			t.Errorf("%s: StampedInFuture(%v) = %v, want %v", c.name, c.at, got, c.want)
		}
	}
}
