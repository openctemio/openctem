// Package placestest is the behavior every llm.PlaceStore must have.
package placestest

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/llm"
)

type rig struct {
	t    *testing.T
	s    llm.PlaceStore
	pass func(time.Duration)
}

const ttl = 400 * time.Millisecond

func (r rig) enter(conn, token string, places int, person bool) (in, held bool) {
	r.t.Helper()
	after, held, err := r.s.Enter(context.Background(), conn, token, places, person, ttl)
	r.must(err)
	return after <= 0, held
}

func (r rig) must(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

func name() string { return "test:" + rand.Text() }

// Run checks a store. pass lets time go by for it: a clock moved on, or a sleep.
func Run(t *testing.T, s llm.PlaceStore, pass func(time.Duration)) {
	t.Run("who gets a place", func(t *testing.T) { rig{t, s, pass}.whoGetsAPlace() })
	t.Run("how a place ends", func(t *testing.T) { rig{t, s, pass}.howAPlaceEnds() })
	t.Run("fewer places for a slow model", func(t *testing.T) { rig{t, s, pass}.adapts() })
}

// More places than the model can answer: halved until it keeps up, one back
// after a run of answers.
func (r rig) adapts() {
	t, ctx, s, c := r.t, context.Background(), r.s, name()
	now := func(want int) {
		t.Helper()
		if _, n, err := s.Used(ctx, c, 10); err != nil || n != want {
			t.Fatalf("%d places now, want %d (%v)", n, want, err)
		}
	}
	late := func(ago time.Duration) { t.Helper(); r.must(s.Adapt(ctx, c, 10, false, ago)) }
	answers := func(n int) {
		t.Helper()
		for range n {
			r.must(s.Adapt(ctx, c, 10, true, 0))
		}
	}
	answers(50)
	now(10)
	late(time.Second)
	now(5)
	late(time.Minute) // it began before the cut: the same slowness
	now(5)
	for _, want := range []int{2, 1, 1} {
		r.pass(20 * time.Millisecond)
		late(0)
		now(want)
	}
	if in, _ := r.enter(c, "one", 10, false); !in {
		t.Error("a slow model gets nothing at all")
	}
	if in, _ := r.enter(c, "two", 10, true); in {
		t.Error("the cut does not count")
	}
	if used, _, err := s.Used(ctx, c, 10); err != nil || used != 1 {
		t.Errorf("%d used (%v)", used, err)
	}
	answers(llm.AnswersForOneMore - 1)
	now(1)
	answers(1)
	now(2)
	r.pass(20 * time.Millisecond)
	late(0)
	answers(9 * llm.AnswersForOneMore)
	now(10)
}

func (r rig) whoGetsAPlace() {
	t, ctx, s, pass, enter, must := r.t, context.Background(), r.s, r.pass, r.enter, r.must
	t.Run("one place stays free for people", func(t *testing.T) {
		c := name()
		for i, want := range []bool{true, true, false} {
			if in, _ := enter(c, "b"+string(rune('0'+i)), 3, false); in != want {
				t.Errorf("background call %d: %v", i, in)
			}
		}
		if in, _ := enter(c, "p1", 3, true); !in {
			t.Error("no place for a person")
		}
		if in, _ := enter(c, "p2", 3, true); in {
			t.Error("a fourth call on three places")
		}
		must(s.Leave(ctx, c, "b0"))
		if in, _ := enter(c, "p2", 3, true); !in {
			t.Error("a place given back is not free")
		}
	})
	t.Run("with two places a person comes next, not first", func(t *testing.T) {
		c := name()
		for _, b := range []string{"b0", "b1"} {
			if in, _ := enter(c, b, 2, false); !in {
				t.Error("triage does not use both places")
			}
		}
		if in, _ := enter(c, "p", 2, true); in {
			t.Fatal("a third call on two places")
		}
		must(s.Leave(ctx, c, "b0"))
		if in, _ := enter(c, "b2", 2, false); in {
			t.Error("triage took the place a person waits for")
		}
		if in, _ := enter(c, "p", 2, true); !in {
			t.Error("the person did not get the next place")
		}
		// The claim is used up: the place after that is anybody's.
		must(s.Leave(ctx, c, "b1"))
		if in, _ := enter(c, "b2", 2, false); !in {
			t.Error("a claim outlives the place it was for")
		}
		// A person who left the page claims nothing for long.
		enter(c, "gone", 2, true)
		must(s.Leave(ctx, c, "b2"))
		pass(llm.ClaimTTL + 100*time.Millisecond)
		if in, _ := enter(c, "b3", 2, false); !in {
			t.Error("somebody who left keeps a place empty")
		}
	})
	t.Run("a single place is for everyone", func(t *testing.T) {
		c := name()
		if in, _ := enter(c, "b", 1, false); !in {
			t.Error("background work never runs on a model with one place")
		}
		if in, _ := enter(c, "p", 1, true); in {
			t.Error("two calls on one place")
		}
	})
}

func (r rig) howAPlaceEnds() {
	t, ctx, s, pass, enter, must := r.t, context.Background(), r.s, r.pass, r.enter, r.must
	t.Run("connections do not share places", func(t *testing.T) {
		a, b := name(), name()
		enter(a, "x", 1, true)
		if in, _ := enter(b, "x", 1, true); !in {
			t.Error("another connection's place was counted")
		}
	})
	t.Run("a dead process gives its place back, a living one keeps it", func(t *testing.T) {
		c := name()
		enter(c, "dead", 2, true)
		enter(c, "alive", 2, true)
		for range 3 {
			pass(ttl / 2)
			must(s.Renew(ctx, c, "alive", ttl))
		}
		if in, _ := enter(c, "next", 2, true); !in {
			t.Error("the dead one still holds its place")
		}
		if in, _ := enter(c, "more", 2, true); in {
			t.Error("the living one lost its place")
		}
		must(s.Renew(ctx, c, "dead", ttl)) // a place that ended does not come back
		must(s.Leave(ctx, c, "alive"))
		if in, _ := enter(c, "more", 2, true); !in {
			t.Error("a late sign of life took a place")
		}
	})
	t.Run("a provider that is away is left alone, then tried once", func(t *testing.T) {
		c := name()
		first, err := s.Down(ctx, c, 0, 0)
		must(err)
		if first != llm.HoldMin {
			t.Errorf("held for %s", first)
		}
		if in, held := enter(c, "p", 5, true); in || !held {
			t.Error("a call goes out while the connection is held")
		}
		// A call that began before the hold teaches nothing, either way.
		again, err := s.Down(ctx, c, time.Minute, 0)
		must(err)
		if again > llm.HoldMin {
			t.Errorf("one outage counted twice: %s", again)
		}
		must(s.Up(ctx, c, time.Minute))
		if in, _ := enter(c, "p", 5, true); in {
			t.Error("an old answer ended the hold")
		}
	})
	t.Run("a provider that names a time is left alone that long", func(t *testing.T) {
		c := name()
		hold, err := s.Down(ctx, c, 0, 40*time.Second)
		must(err)
		if hold != 40*time.Second {
			t.Errorf("held for %s", hold)
		}
		// Two calls at the same time: the longer time counts, also from the one
		// that began before the hold.
		hold, err = s.Down(ctx, c, time.Minute, 2*time.Minute)
		must(err)
		if hold < 110*time.Second || hold > 2*time.Minute {
			t.Errorf("then for %s", hold)
		}
		hold, err = s.Down(ctx, c, time.Minute, 10*time.Second)
		must(err)
		if hold < 100*time.Second {
			t.Errorf("a shorter time ends a longer hold: %s", hold)
		}
		c = name()
		if hold, err = s.Down(ctx, c, 0, 24*time.Hour); err != nil || hold != llm.HoldMax {
			t.Errorf("a day: %s %v", hold, err)
		}
	})
}
