package threatalert

import (
	"testing"
	"time"
)

// The hourly summary waits an hour after the last one. A last one stamped in
// the future (the clock ran ahead and was set back) does not hold it back.
func TestFoldedThisHour(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		last time.Duration
		want bool
	}{
		{"half an hour ago", -30 * time.Minute, true},
		{"an hour ago", -time.Hour, false},
		{"a replica slightly ahead", time.Minute, true},
		{"seven hours ahead", 7 * time.Hour, false},
	} {
		last := now.Add(c.last)
		if got := foldedThisHour(&last, now); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if foldedThisHour(nil, now) {
		t.Error("never sent counts as sent")
	}
}
