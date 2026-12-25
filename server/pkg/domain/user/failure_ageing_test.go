package user

import (
	"testing"
	"time"
)

// One run of failures ages away for every quiet day since the later of the
// last failure and the end of the lock.
func TestCountingFailures(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	const day = 24 * time.Hour
	for name, c := range map[string]struct {
		attempts     int
		last, locked *time.Time
		want         int
	}{
		"fresh":                              {4, ago(time.Hour), nil, 4},
		"just under a day":                   {4, ago(day - time.Second), nil, 4},
		"a day":                              {4, ago(day), nil, 0},
		"ten, a day after the lock":          {10, ago(day + time.Hour), ago(day), 5},
		"ten, a day after the last failure":  {10, ago(day), ago(day - 30*time.Minute), 10},
		"still locked":                       {10, ago(time.Hour), ago(-time.Hour), 10},
		"many, three days":                   {40, ago(4 * day), ago(3 * day), 25},
		"unknown age":                        {4, nil, nil, 0},
		"locked before the time was kept":    {5, nil, ago(time.Hour), 5},
		"the clock went back a little":       {4, ago(-time.Minute), nil, 4},
		"an old failure before a newer lock": {5, ago(3 * day), ago(time.Hour), 5},
	} {
		if got := AgedFailures(c.attempts, 5, c.last, c.locked, now); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
