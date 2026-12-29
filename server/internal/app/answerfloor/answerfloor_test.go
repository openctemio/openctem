package answerfloor

import (
	"context"
	"testing"
	"time"
)

func TestHold_WaitsForTheRest(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		since   time.Time
		elapsed time.Duration
		want    time.Duration
	}{
		{"nothing done yet", start, 0, 100 * time.Millisecond},
		{"part of it used by the work", start, 30 * time.Millisecond, 70 * time.Millisecond},
		{"exactly used up", start, 100 * time.Millisecond, 0},
		{"the work took longer", start, time.Second, 0},
		{"no password was checked", time.Time{}, 0, 0},
	} {
		var waited time.Duration
		f := NewWithClock(100*time.Millisecond, func() time.Time { return start.Add(tc.elapsed) },
			func(_ context.Context, d time.Duration) { waited += d })
		f.Hold(context.Background(), tc.since)
		if waited != tc.want {
			t.Errorf("%s: waited %v, want %v", tc.name, waited, tc.want)
		}
	}
	var none *Floor
	none.Hold(context.Background(), none.Now())
}

func TestHold_EndsWithTheRequest(t *testing.T) {
	f := New(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Hold(ctx, f.Now()); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting after the request was canceled")
	}
}
