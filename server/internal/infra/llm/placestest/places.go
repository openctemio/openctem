// Package placestest is the behavior every llm.PlaceStore must have.
package placestest

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"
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
	t.Run("one call alone does not cut", func(t *testing.T) { rig{t, s, pass}.probes() })
	t.Run("more places where they help", func(t *testing.T) { rig{t, s, pass}.finds() })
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
		must(s.Up(ctx, c, "", time.Minute))
		if in, _ := enter(c, "p", 5, true); in {
			t.Error("an old answer ended the hold")
		}
	})
	t.Run("a provider that fails on some findings only", func(t *testing.T) {
		c := name()
		fails := func(finding string, want bool, when string) {
			t.Helper()
			got, err := s.FailedOn(ctx, c, finding)
			must(err)
			if got != want {
				t.Errorf("%s, %s: it is this finding: %v", finding, when, got)
			}
		}
		answers := func(finding string, ago time.Duration) {
			t.Helper()
			pass(20 * time.Millisecond)
			must(s.Up(ctx, c, finding, ago))
		}
		fails("a", false, "the first time")
		fails("b", false, "the first time")
		fails("a", false, "nobody was answered since")
		_, err := s.Down(ctx, c, 0, 0)
		must(err)
		answers("x", time.Minute)
		fails("a", false, "an answer to a call from before the hold")
		answers("x", 0)
		fails("a", true, "others were answered")
		fails("b", true, "others were answered, and it failed on another")
		fails("a", true, "known already")
		answers("a", 0)
		fails("a", false, "it was answered itself")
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

// Busy is a connection that finds its number, with work that waits (Found(2)).
type Busy struct {
	T    *testing.T
	S    llm.PlaceStore
	Pass func(time.Duration)
	Conn string
}

// Now is how many places it gets.
func (b Busy) Now() int {
	b.T.Helper()
	_, n, err := b.S.Used(context.Background(), b.Conn, llm.Found(2))
	if err != nil {
		b.T.Fatal(err)
	}
	return n
}

// Wait takes every place and asks for one more.
func (b Busy) Wait() {
	b.T.Helper()
	ctx := context.Background()
	var taken []string
	defer func() {
		for _, token := range taken {
			_ = b.S.Leave(ctx, b.Conn, token)
		}
	}()
	for i := range llm.MaxFoundPlaces + 1 {
		token := fmt.Sprint("w", i)
		after, _, err := b.S.Enter(ctx, b.Conn, token, llm.Found(2), false, time.Minute)
		if err != nil {
			b.T.Fatal(err)
		}
		taken = append(taken, token)
		if after > 0 {
			return
		}
	}
	b.T.Fatal("there is always a place")
}

// Answers lets n answers come, one every d.
func (b Busy) Answers(n int, d time.Duration) {
	b.T.Helper()
	for range n {
		b.Pass(d)
		if err := b.S.Adapt(context.Background(), b.Conn, llm.Found(2), true, 0); err != nil {
			b.T.Fatal(err)
		}
	}
}

// Round is work that waits and enough answers for one decision.
func (b Busy) Round(d time.Duration) int {
	b.T.Helper()
	b.Wait()
	b.Answers(b.Now()+llm.AnswersForOneMore+1, d)
	return b.Now()
}

// each is how long one call takes. More at once make answers come faster, which
// must show on a busy machine too: in pauses of 2 ms it does not.
const each = 240 * time.Millisecond

func (r rig) finds() {
	start := func(t *testing.T) Busy { t.Helper(); return Busy{T: t, S: r.s, Pass: r.pass, Conn: name()} }
	grown := func(t *testing.T, steps ...int) Busy {
		t.Helper()
		b, n := start(t), 2
		for _, want := range steps {
			if got := b.Round(each / time.Duration(llm.BackgroundPlaces(n))); got != want {
				t.Fatalf("%d after %d, want %d", got, n, want)
			}
			n = want
		}
		return b
	}
	r.t.Run("a model that does more at once", func(t *testing.T) {
		b := grown(t, 4, 6, 10, 16, 16)
		// A number somebody enters now counts, whatever was found.
		if _, n, err := b.S.Used(context.Background(), b.Conn, 3); err != nil || n != 3 {
			t.Errorf("chosen 3: %d (%v)", n, err)
		}
		if _, n, err := b.S.Used(context.Background(), b.Conn, 30); err != nil || n != 30 {
			t.Errorf("chosen 30: %d (%v)", n, err)
		}
	})
	r.t.Run("a model that does not", func(t *testing.T) {
		b := grown(t, 4)
		if got := b.Round(each / 2); got != 2 {
			t.Errorf("%d kept without a gain", got)
		}
		if got := b.Round(each / 2); got != 2 {
			t.Errorf("%d tried again at once", got)
		}
	})
	r.t.Run("without work that waits", func(t *testing.T) {
		b := start(t)
		if b.Answers(100, 0); b.Now() != 2 {
			t.Errorf("%d", b.Now())
		}
	})
	r.t.Run("too late", func(t *testing.T) {
		b := grown(t, 4, 6, 10)
		r.must(b.S.Adapt(context.Background(), b.Conn, llm.Found(2), false, 0))
		if b.Now() != 5 {
			t.Errorf("%d after a late answer", b.Now())
		}
		if got := b.Round(each / 4); got != 6 {
			t.Errorf("%d: want 6, what it had before the try with 10", got)
		}
		if got := b.Round(each / 5); got != 6 {
			t.Errorf("%d: more is tried right after a late answer", got)
		}
	})
	r.t.Run("one stays free for people", func(t *testing.T) {
		b := grown(t, 4)
		for i, want := range []bool{true, true, true, false} {
			if in, _ := r.enter(b.Conn, fmt.Sprint("b", i), llm.Found(2), false); in != want {
				t.Errorf("queue call %d: %v", i, in)
			}
		}
		if in, _ := r.enter(b.Conn, "p", llm.Found(2), true); !in {
			t.Error("no place for a person")
		}
	})
	r.t.Run("a chosen number is never passed", func(t *testing.T) {
		c := name()
		for range 50 {
			for _, token := range []string{"1", "2", "3", "4"} {
				if in, _ := r.enter(c, token, 3, true); in == (token == "4") {
					t.Fatalf("place %s: %v", token, in)
				}
			}
			r.must(r.s.Adapt(context.Background(), c, 3, true, 0))
			for _, token := range []string{"1", "2", "3"} {
				r.must(r.s.Leave(context.Background(), c, token))
			}
		}
	})
}

// While the connection is held one call runs. That it fails too says nothing about
// how many at once are too many, for a chosen number and for one that is found.
func (r rig) probes() {
	ctx := context.Background()
	for kind, places := range map[string]int{"chosen": 16, "found": llm.Found(16)} {
		r.t.Run(kind, func(t *testing.T) {
			c := name()
			now := func(want int, when string) {
				t.Helper()
				if _, n, err := r.s.Used(ctx, c, places); err != nil || n != want {
					t.Errorf("%s: %d places, want %d (%v)", when, n, want, err)
				}
			}
			// A call that began ago is refused.
			refused := func(ago time.Duration) {
				t.Helper()
				r.must(r.s.Adapt(ctx, c, places, false, ago))
				_, err := r.s.Down(ctx, c, ago, 0)
				r.must(err)
			}
			refused(0)
			now(8, "the first refusal")
			for range 4 {
				r.pass(20 * time.Millisecond)
				refused(5 * time.Millisecond)
			}
			now(8, "four calls alone")
			r.pass(20 * time.Millisecond)
			r.must(r.s.Adapt(ctx, c, places, false, 5*time.Millisecond))
			now(8, "a late answer to a call alone")

			r.pass(20 * time.Millisecond)
			r.must(r.s.Up(ctx, c, "", 0))
			r.must(r.s.Adapt(ctx, c, places, true, 0))
			now(8, "an answer")
			r.pass(20 * time.Millisecond)
			refused(0)
			now(4, "a refusal with all at work")

			// It was away, not overloaded; a call from before that comes too late.
			c = name()
			r.pass(20 * time.Millisecond)
			_, err := r.s.Down(ctx, c, 0, 0)
			r.must(err)
			r.must(r.s.Adapt(ctx, c, places, false, time.Minute))
			now(8, "a late answer to a call from before the hold")
		})
	}
}

// ComesBack checks how a connection that found its number gets back to it after a
// refusal: one more after each 20 answers, without the rest of 10 minutes, which
// is for more than it had. The next refusal within 20 minutes does not: there the
// number was too high.
func ComesBack(t *testing.T, s llm.PlaceStore, pass func(time.Duration), later func(conn string, d time.Duration)) {
	b := Busy{T: t, S: s, Pass: pass, Conn: name()}
	n := 2
	for _, want := range []int{4, 6, 10, 16, 16} {
		if got := b.Round(each / time.Duration(llm.BackgroundPlaces(n))); got != want {
			t.Fatalf("%d after %d, want %d", got, n, want)
		}
		n = want
	}
	refused := func(want int) {
		t.Helper()
		pass(20 * time.Millisecond)
		if err := s.Adapt(context.Background(), b.Conn, llm.Found(2), false, 0); err != nil {
			t.Fatal(err)
		}
		if got := b.Now(); got != want {
			t.Fatalf("%d after a refusal, want %d", got, want)
		}
	}
	for hour := range 3 {
		refused(8)
		for want := 9; want <= 16; want++ {
			b.Wait()
			b.Answers(llm.AnswersForOneMore, time.Millisecond)
			if got := b.Now(); got != want {
				t.Fatalf("hour %d: %d, want %d", hour, got, want)
			}
		}
		later(b.Conn, time.Hour)
	}
	refused(8)
	b.Answers(8*llm.AnswersForOneMore, time.Millisecond)
	later(b.Conn, 15*time.Minute)
	refused(8)
	b.Wait()
	b.Answers(3*llm.AnswersForOneMore, time.Millisecond)
	if got := b.Now(); got != 8 {
		t.Errorf("%d: the second refusal within 20 minutes says 16 is too many", got)
	}
}

// RestsLonger checks when more is tried after a late answer or a refusal: after 10
// minutes, and twice as late after each such try that ends the same way, up to two
// hours. A try that helps begins anew. later lets a long time go by for a connection.
func RestsLonger(t *testing.T, s llm.PlaceStore, pass func(time.Duration), later func(conn string, d time.Duration)) {
	b := Busy{T: t, S: s, Pass: pass, Conn: name()}
	const slow, fast = 20 * time.Millisecond, time.Millisecond
	backTo := func(want int) {
		t.Helper()
		b.Answers(2*llm.AnswersForOneMore, fast)
		if got := b.Now(); got != want {
			t.Fatalf("%d, want what worked before the try, %d", got, want)
		}
	}
	late := func(want int) {
		t.Helper()
		pass(20 * time.Millisecond)
		if err := s.Adapt(context.Background(), b.Conn, llm.Found(2), false, 0); err != nil {
			t.Fatal(err)
		}
		if got := b.Now(); got != want {
			t.Fatalf("%d after a late answer, want %d", got, want)
		}
	}
	triesAfter := func(rest time.Duration, next int) {
		t.Helper()
		n := b.Now()
		later(b.Conn, rest-time.Minute)
		if got := b.Round(fast); got != n {
			t.Fatalf("%d a minute before %s are over, want %d", got, rest, n)
		}
		later(b.Conn, time.Minute)
		if got := b.Round(slow); got != next {
			t.Fatalf("%d after %s, want a try with %d", got, rest, next)
		}
	}
	if b.Round(slow) != 4 || b.Round(fast) != 6 {
		t.Fatalf("%d, want a try with 6", b.Now())
	}
	late(3)
	backTo(4)
	triesAfter(10*time.Minute, 6)
	late(3)
	backTo(4)
	triesAfter(20*time.Minute, 6)
	for _, rest := range []time.Duration{40 * time.Minute, 80 * time.Minute, 2 * time.Hour, 2 * time.Hour} {
		late(3)
		backTo(4)
		triesAfter(rest, 6)
	}
	// 6 helps this time and is kept; a late answer to the next try is a first one.
	if got := b.Round(fast); got != 10 {
		t.Fatalf("%d, want 6 kept and a try with 10", got)
	}
	late(5)
	// Another one before anything was tried makes the rest no longer.
	late(2)
	late(1)
	b.Answers(llm.AnswersForOneMore, fast) // back to the start, one by one
	triesAfter(10*time.Minute, 4)
}

// lates is a connection some questions of which get no answer in time.
type lates struct {
	Busy
	places int
	later  func(conn string, d time.Duration)
}

// limit is the time a question gets.
const limit = time.Minute

func (l lates) want(n int, when string) {
	l.T.Helper()
	if _, now, err := l.S.Used(context.Background(), l.Conn, l.places); err != nil || now != n {
		l.T.Errorf("%s: %d places, want %d (%v)", when, now, n, err)
	}
}

func (l lates) late(calls ...string) {
	l.T.Helper()
	for _, call := range calls {
		if err := l.S.Late(context.Background(), l.Conn, call, l.places, limit); err != nil {
			l.T.Fatal(err)
		}
	}
}

func (l lates) answered(n int) {
	l.T.Helper()
	for range n {
		if err := l.S.Up(context.Background(), l.Conn, "", 0); err != nil {
			l.T.Fatal(err)
		}
	}
}

func (l lates) refused() {
	l.T.Helper()
	if err := l.S.Adapt(context.Background(), l.Conn, l.places, false, 0); err != nil {
		l.T.Fatal(err)
	}
}

// Lates checks what a question without an answer in time does to the others: alone
// nothing; two different ones with hardly an answer beside them halve the places.
// later lets a long time go by for a connection.
func Lates(t *testing.T, s llm.PlaceStore, pass func(time.Duration), later func(conn string, d time.Duration)) {
	// How many places a connection has: a chosen number, or one it found.
	kinds := map[string]func(t *testing.T, n int) lates{
		"chosen": func(t *testing.T, n int) lates {
			return lates{Busy{T: t, S: s, Pass: pass, Conn: name()}, n, later}
		},
		"found": func(t *testing.T, n int) lates {
			return lates{Busy{T: t, S: s, Pass: pass, Conn: name()}, llm.Found(n), later}
		},
	}
	for kind, with := range kinds {
		t.Run(kind+" one silent question and few others", func(t *testing.T) {
			l := with(t, 6)
			for try := range 3 {
				l.answered(4)
				l.late("silent")
				l.want(6, fmt.Sprint("try ", try+1))
				l.later(l.Conn, 90*time.Second)
			}
		})
		t.Run(kind+" one silent question alone", func(t *testing.T) {
			l := with(t, 2)
			for try := range 3 {
				l.late("silent")
				l.want(2, fmt.Sprint("try ", try+1))
				l.later(l.Conn, 90*time.Second)
			}
		})
		t.Run(kind+" all hang", func(t *testing.T) {
			l := with(t, 6)
			l.late("1", "2", "3", "4", "5")
			l.want(3, "late together: one cut")
			l.later(l.Conn, 2*time.Minute)
			l.late("1")
			l.want(3, "the first one after the cut")
			l.late("2")
			l.want(1, "the second one after the cut")
		})
		t.Run(kind+" hangs with one at a time", func(t *testing.T) {
			l := with(t, 2)
			l.late("1")
			l.later(l.Conn, limit)
			l.late("2")
			l.want(1, "a second question is late")
		})
		t.Run(kind+" two late ones long apart", func(t *testing.T) {
			l := with(t, 4)
			l.late("1")
			l.later(l.Conn, llm.LateWindow*limit+time.Second)
			l.late("2")
			l.want(4, "not in one window")
		})
		t.Run(kind+" slow for all", func(t *testing.T) {
			l := with(t, 6)
			l.answered(3)
			l.late("1", "2")
			l.want(3, "two late, three answered")
		})
		t.Run(kind+" two silent ones at a model that answers", func(t *testing.T) {
			l := with(t, 6)
			l.answered(12)
			l.late("1", "2")
			l.want(6, "two late, twelve answered")
		})
		t.Run(kind+" a refusal", func(t *testing.T) {
			l := with(t, 6)
			l.answered(20)
			l.refused()
			l.want(3, "one is enough")
		})
		t.Run(kind+" two processes", func(t *testing.T) {
			l, other := with(t, 10), with(t, 10)
			var wg sync.WaitGroup
			for i := range 8 {
				wg.Go(func() { _ = s.Late(context.Background(), l.Conn, fmt.Sprint(i), l.places, limit) })
			}
			wg.Wait()
			l.want(5, "all at the same moment: one cut")
			other.want(10, "another connection")
		})
	}
	// A question that holds a place while more is tried: b tries 4, and that helps.
	tries := func(t *testing.T) lates {
		t.Helper()
		l := lates{Busy{T: t, S: s, Pass: pass, Conn: name()}, llm.Found(2), later}
		if n := l.Round(each / 2); n != 4 {
			t.Fatalf("%d, want a try with 4", n)
		}
		return l
	}
	disturbed := func(l lates) {
		l.T.Helper()
		l.Wait()
		l.Answers(l.Now()+5, 2*each)
		l.late("silent")
	}
	t.Run("a silent question while more is tried", func(t *testing.T) {
		l := tries(t)
		for range llm.RoundsAnew {
			disturbed(l)
		}
		if n := l.Round(each / 3); n != 6 {
			t.Errorf("%d, want 4 kept and a try with 6", n)
		}
	})
	t.Run("a silent question in every round", func(t *testing.T) {
		l := tries(t)
		for range llm.RoundsAnew + 1 {
			disturbed(l)
		}
		l.Wait()
		if l.Answers(llm.AnswersForOneMore-5, each/3); l.Now() != 2 {
			t.Errorf("%d, want 2: the fourth round is judged, slow as it was", l.Now())
		}
	})
	t.Run("a silent question while a try does not help", func(t *testing.T) {
		l := tries(t)
		disturbed(l)
		if n := l.Round(each / 2); n != 2 {
			t.Errorf("%d, want 2 again", n)
		}
	})
}
