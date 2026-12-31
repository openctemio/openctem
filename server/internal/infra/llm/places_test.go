package llm_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/infra/llm/placestest"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) pass(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)} }

func TestMemoryPlaces(t *testing.T) {
	c := newClock()
	placestest.Run(t, llm.MemoryPlacesAt(c.now), c.pass)
}

// After the hold one call tries; if it fails the next hold is twice as long, up
// to a limit, and an answer opens the connection again for everybody.
func TestPlaces_TheHoldGrowsAndEnds(t *testing.T) {
	ctx, c := context.Background(), newClock()
	s := llm.MemoryPlacesAt(c.now)
	want := llm.HoldMin
	for range 10 {
		c.pass(time.Second)
		hold, _ := s.Down(ctx, "x", 0, 0)
		if hold != want {
			t.Fatalf("held for %s, want %s", hold, want)
		}
		want = min(2*want, llm.HoldMax)
		c.pass(hold)
		if after, _, _ := s.Enter(ctx, "x", "probe", 5, false, llm.PlaceTTL); after > 0 {
			t.Fatal("nobody tries after the hold")
		}
		if after, _, _ := s.Enter(ctx, "x", "second", 5, true, llm.PlaceTTL); after <= 0 {
			t.Fatal("two calls try at once")
		}
		_ = s.Leave(ctx, "x", "probe")
	}
	c.pass(time.Second)
	_ = s.Up(ctx, "x", "", 0)
	for _, tk := range []string{"a", "b", "c"} {
		if after, _, _ := s.Enter(ctx, "x", tk, 5, true, llm.PlaceTTL); after > 0 {
			t.Error("still held after an answer")
		}
	}
}

func TestPlacesFor(t *testing.T) {
	for _, tc := range []struct {
		chosen   int
		provider string
		want     int
	}{{0, "claude", 5}, {0, "openai", 5}, {0, "openai_compatible", 2}, {8, "openai_compatible", 8}, {1, "claude", 1}, {5000, "claude", 100}} {
		if got := llm.PlacesFor(tc.chosen, tc.provider); got != tc.want {
			t.Errorf("%+v: %d", tc, got)
		}
	}
}

// busyModel answers after a while and counts the calls it has at once.
type busyModel struct {
	now, most, calls atomic.Int64
	takes            time.Duration
	held             chan struct{} // when set, an answer comes once it is closed
	err              error
}

func (*busyModel) Name() string    { return "busy" }
func (*busyModel) Model() string   { return "busy-1" }
func (*busyModel) Validate() error { return nil }
func (m *busyModel) Complete(ctx context.Context, _ llm.CompletionRequest) (*llm.CompletionResponse, error) {
	n := m.now.Add(1)
	defer m.now.Add(-1)
	for {
		top := m.most.Load()
		if n <= top || m.most.CompareAndSwap(top, n) {
			break
		}
	}
	m.calls.Add(1)
	if m.held != nil {
		<-m.held
	}
	time.Sleep(m.takes)
	return &llm.CompletionResponse{Content: "{}"}, m.err
}

// Two replicas share the store: together they never pass the places, a person
// waits for one, and work nobody watches is told to come back.
func TestPlaced_NeverMoreCallsThanPlaces(t *testing.T) {
	model, store := &busyModel{takes: 5 * time.Millisecond}, llm.NewMemoryPlaces()
	replicas := []llm.Provider{llm.WithPlaces(model, store, "own:1", 2), llm.WithPlaces(model, store, "own:1", 2)}
	var wg sync.WaitGroup
	var answered atomic.Int64
	for i := range 6 {
		wg.Go(func() {
			if _, err := replicas[i%2].Complete(context.Background(), llm.CompletionRequest{}); err == nil {
				answered.Add(1)
			}
		})
	}
	wg.Wait()
	if model.most.Load() > 2 || answered.Load() != 6 {
		t.Errorf("%d at once, %d answered", model.most.Load(), answered.Load())
	}

	model.held = make(chan struct{})
	for _, r := range replicas {
		wg.Go(func() { _, _ = r.Complete(llm.Background(context.Background(), 0), llm.CompletionRequest{}) })
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for model.now.Load() < 2 && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	before := model.calls.Load()
	_, err := replicas[1].Complete(llm.Background(ctx, 0), llm.CompletionRequest{})
	var wait *llm.WaitError
	if !errors.As(err, &wait) || wait.After <= 0 || model.calls.Load() != before {
		t.Errorf("a third background call on two places: %v", err)
	}
	close(model.held)
	wg.Wait()
}

// A provider that is away holds the connection; an answer it did give, and a
// caller that left, do not.
func TestPlaced_OnlyAnOutageHolds(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		held bool
	}{
		"away":       {llm.ErrUnavailable, true},
		"overloaded": {llm.ErrRateLimited, true},
		"answered":   {nil, false},
		"declined":   {llm.ErrRefused, false},
		"too slow":   {llm.ErrTimeout, false},
		"gone":       {llm.ErrContextCanceled, false},
		"changed":    {llm.ErrConnectionChanged, false},
	} {
		model := &busyModel{err: tc.err}
		p := llm.WithPlaces(model, llm.NewMemoryPlaces(), "c", 5)
		_, err := p.Complete(context.Background(), llm.CompletionRequest{})
		var wait *llm.WaitError
		if errors.As(err, &wait) != tc.held || (tc.err != nil && !errors.Is(err, tc.err)) {
			t.Errorf("%s: %v", name, err)
		}
		_, _ = p.Complete(context.Background(), llm.CompletionRequest{})
		if again := model.calls.Load() == 2; again == tc.held {
			t.Errorf("%s: asked again %v", name, again)
		}
	}
}

// A reserved place is the one the call uses, and goes back once.
func TestReserve(t *testing.T) {
	model := &busyModel{}
	p := llm.WithPlaces(model, llm.NewMemoryPlaces(), "c", 1)
	ctx, leave, err := llm.Reserve(llm.Background(context.Background(), 0), p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Errorf("the reserved place is not used: %v", err)
	}
	if _, _, err := llm.Reserve(llm.Background(context.Background(), 0), p); err == nil {
		t.Error("the place was given back by the call")
	}
	leave()
	leave()
	if _, leave, err = llm.Reserve(llm.Background(context.Background(), 0), p); err != nil {
		t.Error("the place did not come back")
	}
	leave()
}

// An organization past its own minute limit does not stop the others that share
// the connection.
func TestPlaced_OwnMinuteLimitHoldsNobody(t *testing.T) {
	model, store := &busyModel{}, llm.NewMemoryPlaces()
	ctx := context.Background()
	limited := llm.WithPlaces(llm.Limited(model), store, "platform", 5)
	if _, err := limited.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, llm.ErrRateLimited) {
		t.Fatal(err)
	}
	if _, err := limited.Complete(llm.Background(ctx, 0), llm.CompletionRequest{}); err == nil {
		t.Fatal("a background call passed the limit")
	}
	if _, err := llm.WithPlaces(model, store, "platform", 5).Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Errorf("another organization is held: %v", err)
	}
}

// A person's call waits for 10 seconds at most, and leaves an answer the time
// it needs when the request has a deadline: it ends as "busy", never cut.
func TestPlaced_APersonIsToldInTime(t *testing.T) {
	for name, tc := range map[string]struct {
		deadline, most time.Duration
	}{
		"no deadline":         {0, 10 * time.Second},
		"a request of 30 s":   {30 * time.Second, 10 * time.Second},
		"a request of 6 s":    {6 * time.Second, 2 * time.Second},
		"a request that ends": {time.Millisecond, time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				model, store := &busyModel{takes: time.Hour}, llm.NewMemoryPlaces()
				p := llm.WithPlaces(model, store, "own:1", 1)
				go func() { _, _ = p.Complete(context.Background(), llm.CompletionRequest{}) }()
				synctest.Wait()
				ctx := context.Background()
				if tc.deadline > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.deadline)
					defer cancel()
				}
				began := time.Now()
				_, err := p.Complete(ctx, llm.CompletionRequest{})
				var wait *llm.WaitError
				if took := time.Since(began); !errors.As(err, &wait) || took > tc.most {
					t.Errorf("after %s: %v", took, err)
				}
				if n := model.calls.Load(); n != 1 {
					t.Errorf("%d calls", n)
				}
				time.Sleep(2 * time.Hour)
			})
		})
	}
}

// More is tried again after a while, later after a late answer; what a day-long run
// finds never passes the ceiling.
func TestFound_TriesAgainLater(t *testing.T) {
	c := newClock()
	b := placestest.Busy{T: t, S: llm.MemoryPlacesAt(c.now), Pass: c.pass, Conn: "c"}
	if b.Round(100*time.Millisecond) != 4 || b.Round(100*time.Millisecond) != 2 {
		t.Fatalf("%d places, want a try that does not help", b.Now())
	}
	c.pass(llm.RestAfterNoGain - 5*time.Minute)
	if got := b.Round(100 * time.Millisecond); got != 2 {
		t.Errorf("%d: too early", got)
	}
	c.pass(10 * time.Minute)
	if got := b.Round(100 * time.Millisecond); got != 4 {
		t.Errorf("%d: never tried again", got)
	}
}

func TestFound_RestsLongerAfterEachFailedTry(t *testing.T) {
	c := newClock()
	placestest.RestsLonger(t, llm.MemoryPlacesAt(c.now), c.pass, func(_ string, d time.Duration) { c.pass(d) })
}

func TestFound_ComesBackAfterARefusal(t *testing.T) {
	c := newClock()
	placestest.ComesBack(t, llm.MemoryPlacesAt(c.now), c.pass, func(_ string, d time.Duration) { c.pass(d) })
}

func TestPlaces_LateQuestions(t *testing.T) {
	c := newClock()
	placestest.Lates(t, llm.MemoryPlacesAt(c.now), c.pass, func(_ string, d time.Duration) { c.pass(d) })
}

// The start counts for what is planned; a chosen number is no start.
func TestPlaceRange(t *testing.T) {
	for places, want := range map[int][2]int{llm.Found(2): {2, 16}, llm.Found(5): {5, 16}, 3: {3, 3}, 100: {100, 100}} {
		if start, most := llm.PlaceRange(places); start != want[0] || most != want[1] {
			t.Errorf("%d: %d to %d", places, start, most)
		}
	}
	if got := llm.PlacesOf(llm.WithPlaces(&busyModel{}, llm.NewMemoryPlaces(), "c", llm.Found(5))); got != 4 {
		t.Errorf("%d", got)
	}
}

// A minute of refusals: the first one halves the places, the calls that try after
// each hold do not.
func TestPlaced_OneMinuteOfRefusals(t *testing.T) {
	for kind, places := range map[string]int{"chosen": 16, "found": llm.Found(16)} {
		c, model := newClock(), &busyModel{err: llm.ErrRateLimited}
		s := llm.MemoryPlacesAt(c.now)
		p := llm.WithPlaces(model, s, "c", places)
		for range 5 {
			c.pass(time.Second)
			var wait *llm.WaitError
			if _, err := p.Complete(t.Context(), llm.CompletionRequest{}); !errors.As(err, &wait) {
				t.Fatalf("%s: %v", kind, err)
			}
			c.pass(wait.After)
		}
		c.pass(time.Second)
		model.err = nil
		if _, err := p.Complete(t.Context(), llm.CompletionRequest{}); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if _, n, _ := s.Used(t.Context(), "c", places); n != 8 || model.calls.Load() != 6 {
			t.Errorf("%s: %d places after %d calls, want 8 after 6", kind, n, model.calls.Load())
		}
	}
}

// oneSlow answers in 5 to 7 seconds, and one question of 50 never within the time
// limit of a minute; or, when all is set, none.
//
// The answers do not all take the same time. With one time for all they come in
// waves, and 20 of them measure where in a wave the round began more than how many
// places there are: a try for more can then look useless and is made again only
// after RestAfterNoGain, in some runs and not in others.
type oneSlow struct {
	llm.Provider
	calls atomic.Int64
	all   atomic.Bool
}

func (p *oneSlow) Complete(context.Context, llm.CompletionRequest) (*llm.CompletionResponse, error) {
	n := p.calls.Add(1)
	if n%50 == 0 || p.all.Load() {
		time.Sleep(time.Minute)
		return nil, llm.ErrTimeout
	}
	time.Sleep(5*time.Second + time.Duration(n*137%2000)*time.Millisecond)
	return &llm.CompletionResponse{}, nil
}

// A question the model never answers in time does not keep the connection slow; a
// model that is late for all is asked less.
func TestPlaced_OneLateQuestionIsNotOverload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		model, store := &oneSlow{}, llm.NewMemoryPlaces()
		p := llm.WithPlaces(model, store, "c", llm.Found(2))
		ctx, stop := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		for range 20 { // work that always waits
			wg.Go(func() {
				for ctx.Err() == nil {
					if _, err := p.Complete(llm.Background(ctx, 0), llm.CompletionRequest{}); err != nil {
						time.Sleep(time.Second)
					}
				}
			})
		}
		places := func() int {
			_, n, err := store.Used(ctx, "c", llm.Found(2))
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		time.Sleep(30 * time.Minute)
		if n := places(); n != llm.MaxFoundPlaces {
			t.Errorf("%d places after half an hour, want %d", n, llm.MaxFoundPlaces)
		}
		model.all.Store(true)
		time.Sleep(4 * time.Minute)
		if n := places(); n > 4 {
			t.Errorf("%d places at a model that is late for all", n)
		}
		stop()
		wg.Wait()
	})
}

// asked is a model that is silent on some questions and slow on others.
type asked struct {
	llm.Provider
	silent func(finding string) bool
	takes  time.Duration
}

func (p asked) Complete(ctx context.Context, r llm.CompletionRequest) (*llm.CompletionResponse, error) {
	if p.silent(r.UserPrompt) {
		time.Sleep(time.Minute)
		return nil, llm.ErrTimeout
	}
	time.Sleep(p.takes)
	return &llm.CompletionResponse{Content: "about " + r.UserPrompt}, nil
}

func ask(ctx context.Context, p llm.Provider, finding string) (*llm.CompletionResponse, error) {
	return p.Complete(llm.Background(llm.WithFinding(ctx, finding), 0), llm.CompletionRequest{UserPrompt: finding})
}

// Two organizations use one connection. The late questions of one count for the
// connection; the other one sees its number and nothing about them.
func TestPlaced_ALateQuestionOfAnotherOrganizationIsNotNamed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := llm.NewMemoryPlaces()
		model := asked{silent: func(f string) bool { return strings.HasSuffix(f, "silent") }, takes: 100 * time.Millisecond}
		a, b := llm.WithPlaces(model, store, "shared", 6), llm.WithPlaces(model, store, "shared", 6)
		seen := func(when string, places int) {
			t.Helper()
			res, err := ask(t.Context(), b, "b-1")
			usage, ok := llm.UsageOf(t.Context(), b)
			if told := fmt.Sprintf("%+v %v %+v", res, err, usage); err != nil || !ok || strings.Contains(told, "a-") || strings.Contains(told, "late") {
				t.Errorf("%s: %s", when, told)
			}
			if usage.Now != places {
				t.Errorf("%s: %d places, want %d", when, usage.Now, places)
			}
		}
		if _, err := ask(t.Context(), a, "a-silent"); !errors.Is(err, llm.ErrTimeout) {
			t.Fatal(err)
		}
		seen("one question of A", 6)
		if _, err := ask(t.Context(), b, "b-silent"); !errors.Is(err, llm.ErrTimeout) || strings.Contains(err.Error(), "a-") {
			t.Fatal(err)
		}
		seen("one of A and one of B", 3)
	})
}

// An answer that comes after the time limit is thrown away by who asked: it is a
// late one and none of the answers that show a model that keeps up.
func TestPlaced_AnAnswerAfterTheLimitIsLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := llm.NewMemoryPlaces()
		p := llm.WithPlaces(asked{silent: func(string) bool { return false }, takes: 61 * time.Second}, store, "c", 6)
		var wg sync.WaitGroup
		for i := range 5 {
			wg.Go(func() {
				ctx, done := context.WithTimeout(t.Context(), time.Minute)
				defer done()
				_, _ = ask(ctx, p, fmt.Sprint("f-", i))
			})
		}
		wg.Wait()
		if _, n, err := store.Used(t.Context(), "c", 6); err != nil || n != 3 {
			t.Errorf("%d places, want 3 (%v)", n, err)
		}
	})
}

// noLate is a store that cannot say which calls were late.
type noLate struct{ llm.PlaceStore }

func (noLate) Late(context.Context, string, string, int, time.Duration) error {
	return errors.New("away")
}

func TestPlaced_WithoutTheStoreALateQuestionHalves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := llm.NewMemoryPlaces()
		p := llm.WithPlaces(asked{silent: func(string) bool { return true }}, noLate{store}, "c", 6)
		if _, err := ask(t.Context(), p, "f"); !errors.Is(err, llm.ErrTimeout) {
			t.Errorf("the call returns %v", err)
		}
		if _, n, err := store.Used(t.Context(), "c", 6); err != nil || n != 3 {
			t.Errorf("%d places, want 3 (%v)", n, err)
		}
	})
}
