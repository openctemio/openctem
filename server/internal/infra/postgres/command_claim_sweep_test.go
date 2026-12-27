package postgres

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// line is a queue of blocked rows in one stream, for the sweep's own rules
// without a database: the row at runnable (0: none) can be claimed.
type line struct {
	rows, runnable int
	reads          []int
	headFree       bool
}

func (l *line) at(i int) sweepPosition {
	return sweepPosition{stream: "s", at: time.Unix(int64(i), 0).UTC().Format(time.RFC3339), id: "x"}
}

func (l *line) read(state sweepState, rows int, _ bool) (sweepEnd, error) {
	from := state.at
	l.reads = append(l.reads, rows)
	if l.headFree {
		return sweepEnd{found: 1, next: sweepState{kept: state.kept}}, nil
	}
	start := 0
	for from != (sweepPosition{}) && start < l.rows && !from.before(l.at(start+1)) {
		start++
	}
	end := sweepEnd{blocked: true, next: sweepState{at: l.at(start + rows), kept: state.kept}}
	if start+rows > l.rows {
		end.next.at = sweepPosition{}
	}
	if l.runnable > start && l.runnable <= start+rows {
		end.next.kept = append(end.next.kept, "runnable")
	}
	end.found = len(lastDistinct(end.next.kept, 1))
	return end, nil
}

func TestClaimSweeps_Run(t *testing.T) {
	w := claimWalker{tenant: shared.NewID(), sensor: shared.NewID()}
	run := func(c *claimSweeps, l *line) sweepResult {
		t.Helper()
		l.reads = nil
		got, err := c.run(w, time.Hour, l.read)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	t.Run("one call goes on with longer scans", func(t *testing.T) {
		var c claimSweeps
		l := &line{rows: 100000, runnable: 90000}
		if got := run(&c, l); got != (sweepResult{found: 1, complete: true}) {
			t.Fatalf("got %+v after scans of %v", got, l.reads)
		}
		for _, n := range l.reads {
			if n > maxSweepRows {
				t.Fatalf("a scan of %d rows", n)
			}
		}
		// What was found is offered by every later read at once.
		for range 2 {
			if got := run(&c, l); got.found != 1 || len(l.reads) != 1 {
				t.Fatalf("next call: %+v after %d scans, want the command at once", got, len(l.reads))
			}
		}
	})
	t.Run("nothing claimable is certain after one lap", func(t *testing.T) {
		var c claimSweeps
		l := &line{rows: 60000}
		c.keep(w, sweepState{at: l.at(30000)})
		if got := run(&c, l); got != (sweepResult{complete: true}) {
			t.Fatalf("got %+v after scans of %v, want complete", got, l.reads)
		}
	})
	t.Run("out of scans is incomplete and goes on next time", func(t *testing.T) {
		c := claimSweeps{passes: 1}
		l := &line{rows: 12000, runnable: 11000}
		for i, want := range []sweepResult{{}, {}, {found: 1, complete: true}} {
			if got := run(&c, l); got != want {
				t.Fatalf("call %d: %+v, want %+v", i+1, got, want)
			}
		}
	})
	t.Run("a free head leaves the position", func(t *testing.T) {
		c := claimSweeps{passes: 1}
		l := &line{rows: 12000}
		run(&c, l)
		at := c.state(w).at
		l.headFree = true
		if got := run(&c, l); !got.complete || c.state(w).at != at {
			t.Fatalf("got %+v, position %v, want it still at %v", got, c.state(w).at, at)
		}
	})
	t.Run("the time limit ends the call", func(t *testing.T) {
		now := time.Unix(0, 0)
		c := claimSweeps{now: func() time.Time { return now }}
		l := &line{rows: 1000000}
		got, err := c.run(w, 400*time.Millisecond, func(from sweepState, rows int, heads bool) (sweepEnd, error) {
			if heads != (len(l.reads) == 0) {
				t.Fatalf("scan %d: heads %v", len(l.reads)+1, heads)
			}
			now = now.Add(time.Duration(rows) * 20 * time.Microsecond)
			return l.read(from, rows, heads)
		})
		if took := now.Sub(time.Unix(0, 0)); err != nil || got != (sweepResult{}) || len(l.reads) < 2 || took > 400*time.Millisecond || took < 300*time.Millisecond {
			t.Fatalf("%+v, %v after scans of %v in %v; want most of the limit used and no more", got, err, l.reads, took)
		}
	})
	t.Run("only so many calls scan on at once", func(t *testing.T) {
		c := claimSweeps{sweeping: maxSweeping}
		l := &line{rows: 100000}
		if got := run(&c, l); got.complete || len(l.reads) != 1 {
			t.Fatalf("%+v after %d scans, want one scan, incomplete", got, len(l.reads))
		}
		c.sweeping = 0
		run(&c, l)
		if c.sweeping != 0 {
			t.Fatalf("%d places still taken", c.sweeping)
		}
	})
	t.Run("errors", func(t *testing.T) {
		var c claimSweeps
		boom := errors.New("boom")
		if _, err := c.run(w, time.Hour, func(sweepState, int, bool) (sweepEnd, error) { return sweepEnd{}, boom }); !errors.Is(err, boom) {
			t.Fatalf("first scan: %v", err)
		}
		l, n := &line{rows: 100000}, 0
		got, err := c.run(w, time.Hour, func(from sweepState, rows int, heads bool) (sweepEnd, error) {
			if n++; n > 1 {
				return sweepEnd{}, boom
			}
			return l.read(from, rows, heads)
		})
		if err != nil || got.complete || c.state(w).at == (sweepPosition{}) || c.sweeping != 0 {
			t.Fatalf("a later scan: %+v, %v, position %v; want incomplete and the first scan kept", got, err, c.state(w).at)
		}
	})
}

func TestClaimSweeps_ForgetsTheLongestUnused(t *testing.T) {
	now := time.Unix(0, 0)
	c := claimSweeps{now: func() time.Time { now = now.Add(time.Second); return now }}
	first, second := claimWalker{sensor: shared.NewID()}, claimWalker{sensor: shared.NewID()}
	at := sweepState{at: sweepPosition{stream: "s", at: "a", id: "i"}}
	c.keep(first, at)
	c.keep(second, at)
	c.keep(first, at)
	for range maxClaimWalkers - 1 {
		c.keep(claimWalker{sensor: shared.NewID()}, at)
	}
	if len(c.m) != maxClaimWalkers || c.state(first).at != at.at || c.state(second).at == at.at {
		t.Fatalf("%d positions; first kept: %v, second forgotten: %v", len(c.m), c.state(first).at == at.at, c.state(second).at != at.at)
	}
}

func TestLastDistinct(t *testing.T) {
	if got := lastDistinct([]string{"a", "b", "a", "c"}, 2); !slices.Equal(got, []string{"b", "c"}) {
		t.Fatalf("got %v", got)
	}
}
