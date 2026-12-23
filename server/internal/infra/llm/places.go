package llm

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/safego"
)

// Places: how many calls a model connection gets at the same time, over every
// API replica (docs/architecture/ai-triage.md, "Capacity"). A minute limit does
// not protect a model that answers two questions at once: the third waits there,
// is given up here and asked again, which makes the queue at the model longer.

const (
	// DefaultCloudPlaces and DefaultOwnServerPlaces are the places of a
	// connection whose administrator chose no number.
	DefaultCloudPlaces     = 5
	DefaultOwnServerPlaces = 2
	// MaxPlaces bounds a chosen number.
	MaxPlaces = 100

	// PlaceTTL is how long a place is held without a sign of life: a process
	// that dies gives its places back after this.
	PlaceTTL = 30 * time.Second
	// placeRenew is the sign of life of a call that runs.
	placeRenew = 10 * time.Second

	// personWait is how long a person's call waits for a place, at most. Of a
	// request with a deadline it takes a third: a place won just before the end
	// would pay for an answer nobody gets.
	personWait = 10 * time.Second
	placePoll  = 500 * time.Millisecond
	// ClaimTTL is how long the claim of a person who asked for a place holds
	// without asking again.
	ClaimTTL = 2 * time.Second

	// placesWithOneFree is from how many places on one stays free for people.
	// With fewer, half or all of the model would stand still for it: there a
	// person has the first claim on the next place instead.
	placesWithOneFree = 3

	// PlaceRetry is when to ask again after no place was free.
	PlaceRetry = 5 * time.Second

	// HoldMin and HoldMax bound how long a connection is left alone after it did
	// not answer or was overloaded: the first failure holds it for HoldMin, each
	// further one twice as long.
	HoldMin = 5 * time.Second
	HoldMax = 5 * time.Minute
)

// PlacesFor is the places of a connection: the chosen number, or the default of
// its provider.
func PlacesFor(chosen int, provider string) int {
	if chosen > 0 {
		return min(chosen, MaxPlaces)
	}
	if OwnAddress(provider) {
		return DefaultOwnServerPlaces
	}
	return DefaultCloudPlaces
}

// BackgroundPlaces is how many of a connection's places work nobody watches may
// use at the same time.
func BackgroundPlaces(places int) int {
	if places >= placesWithOneFree {
		return places - 1
	}
	return places
}

// PlaceStore keeps the places and the hold of each connection. Every replica
// uses the same store.
type PlaceStore interface {
	// Enter takes a place under token for ttl. When none is free it returns when
	// to ask again; held says that the connection is left alone after a failure.
	// Background calls get at most BackgroundPlaces. A person who gets no place
	// has a claim for ClaimTTL: background calls leave a place for each claim.
	// While the connection has not answered since a failure, there is one place
	// in all.
	Enter(ctx context.Context, conn, token string, places int, person bool, ttl time.Duration) (after time.Duration, held bool, err error)
	// Renew keeps a place for another ttl.
	Renew(ctx context.Context, conn, token string, ttl time.Duration) error
	// Leave gives it back.
	Leave(ctx context.Context, conn, token string) error
	// Down holds the connection: a call that began `ago` failed because the
	// provider was away or overloaded. A call that began before the hold did
	// not learn anything new. told is how long the provider asked to be left alone
	// (0: it named no time); it makes a hold longer, never shorter, up to HoldMax.
	Down(ctx context.Context, conn string, ago, told time.Duration) (hold time.Duration, err error)
	// Up ends the hold: a call that began `ago`, after the last failure, was
	// answered.
	Up(ctx context.Context, conn string, ago time.Duration) error
}

// WaitError says that no call was made and when to ask again. It is not a
// failure of the run: nothing was sent and nothing was spent.
type WaitError struct {
	After time.Duration
	// Held: the connection is left alone after a failure.
	Held bool
}

func (e *WaitError) Error() string {
	why := "every place of the AI model is taken"
	if e.Held {
		why = "the AI model did not answer and is left alone for a moment"
	}
	return fmt.Sprintf("%s (again in %s)", why, e.After.Round(time.Second))
}

type (
	backgroundKey struct{}
	placeKey      struct{}
)

// Background marks work nobody is watching: it takes no place that is kept for
// people, comes after every person who waits, and waits at most wait for one (0: it does not wait at all).
func Background(ctx context.Context, wait time.Duration) context.Context {
	return context.WithValue(ctx, backgroundKey{}, wait)
}

func isBackground(ctx context.Context) (wait time.Duration, ok bool) {
	wait, ok = ctx.Value(backgroundKey{}).(time.Duration)
	return wait, ok
}

// placedProvider makes a call only from a place of its connection.
type placedProvider struct {
	Provider
	store  PlaceStore
	conn   string
	places int
}

// Reserve takes a place before the work of building the request, and returns a
// context whose calls to this provider use it. leave gives it back. A provider
// without places needs none.
func Reserve(ctx context.Context, p Provider) (_ context.Context, leave func(), err error) {
	pp, ok := p.(*placedProvider)
	if !ok {
		return ctx, func() {}, nil
	}
	leave, err = pp.enter(ctx)
	if err != nil {
		return ctx, func() {}, err
	}
	return context.WithValue(ctx, placeKey{}, pp.conn), leave, nil
}

// Complete makes the call from a place, and tells the store whether the
// provider was there.
func (p *placedProvider) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	if conn, _ := ctx.Value(placeKey{}).(string); conn != p.conn {
		leave, err := p.enter(ctx)
		if err != nil {
			return nil, err
		}
		defer leave()
	}
	began := time.Now()
	res, err := p.Provider.Complete(ctx, req)
	// The outcome is noted also when the caller has gone.
	nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	switch {
	case errors.Is(err, errOwnLimit), errors.Is(err, errNotSent):
		// Nothing was sent, so nothing was learned about the provider. One
		// organization past its own limit must not hold the connection it shares
		// with others.
	case errors.Is(err, ErrUnavailable), errors.Is(err, ErrRateLimited):
		hold, derr := p.store.Down(nctx, p.conn, time.Since(began), toldToWait(err))
		if derr != nil || hold <= 0 {
			hold = HoldMin
		}
		return res, &downError{WaitError: WaitError{After: hold, Held: true}, cause: err}
	case answered(err):
		_ = p.store.Up(nctx, p.conn, time.Since(began))
	}
	return res, err
}

// answered reports a call the provider dealt with, whatever it said.
func answered(err error) bool {
	var wait *WaitError
	return !errors.Is(err, ErrTimeout) && !errors.Is(err, ErrContextCanceled) && !errors.As(err, &wait)
}

// downError is a WaitError that also says what the provider answered: the call
// was made, and failed because the provider was away or overloaded.
type downError struct {
	WaitError
	cause error
}

func (e *downError) Error() string   { return e.WaitError.Error() + ": " + e.cause.Error() }
func (e *downError) Unwrap() []error { return []error{&e.WaitError, e.cause} }

// enter takes a place, waiting as long as this kind of call may.
func (p *placedProvider) enter(ctx context.Context) (leave func(), err error) {
	wait, background := isBackground(ctx)
	if !background {
		wait = personWait
		if deadline, ok := ctx.Deadline(); ok {
			wait = min(wait, time.Until(deadline)/3)
		}
	}
	until := time.Now().Add(wait)
	token := rand.Text()
	for {
		after, held, err := p.store.Enter(ctx, p.conn, token, p.places, !background, PlaceTTL)
		if err != nil {
			// Without the count the model is not protected: nobody goes in.
			return nil, fmt.Errorf("%w: %w", &WaitError{After: PlaceRetry}, err)
		}
		if after <= 0 {
			return p.hold(ctx, token), nil
		}
		// A person is told at once that the model is away.
		if (held && !background) || time.Now().Add(placePoll).After(until) {
			return nil, &WaitError{After: max(after, PlaceRetry), Held: held}
		}
		next := max(after, placePoll)
		if !background {
			next = placePoll // keeps the claim
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, &WaitError{After: PlaceRetry}
			}
			return nil, ErrContextCanceled
		case <-time.After(min(next, time.Until(until))):
		}
	}
}

// hold shows a sign of life for a place until leave is called.
func (p *placedProvider) hold(ctx context.Context, token string) (leave func()) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	safego.Go(nil, "llm:place", func() {
		t := time.NewTicker(placeRenew)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = p.store.Renew(ctx, p.conn, token, PlaceTTL)
			}
		}
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			lctx, lcancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer lcancel()
			_ = p.store.Leave(lctx, p.conn, token)
		})
	}
}

// SetPlaces turns the places on; without a store only the minute limits apply.
func (f *Factory) SetPlaces(s PlaceStore) { f.places = s }

// placed is the outermost wrapper: a call that finds no place spends nothing of
// the minute limits.
func (f *Factory) placed(p Provider, err error, conn string, places int) (Provider, error) {
	if err != nil || p == nil || f.places == nil {
		return p, err
	}
	return WithPlaces(p, f.places, conn, places), nil
}

// WithPlaces lets p make at most places calls at the same time on conn, together
// with every other provider of that connection on the same store.
func WithPlaces(p Provider, s PlaceStore, conn string, places int) Provider {
	return &placedProvider{Provider: p, store: s, conn: conn, places: places}
}

// memoryPlaces is the store of a single process (no Redis, tests).
type memoryPlaces struct {
	mu    sync.Mutex
	now   func() time.Time
	conns map[string]*memoryConn
}

type memoryConn struct {
	taken   map[string]time.Time // token: until
	claims  map[string]time.Time // token of a person who waits: until
	until   time.Time
	opened  time.Time
	backoff time.Duration
}

// NewMemoryPlaces keeps the places in this process.
func NewMemoryPlaces() PlaceStore { return newMemoryPlaces(time.Now) }

func newMemoryPlaces(now func() time.Time) *memoryPlaces {
	return &memoryPlaces{now: now, conns: map[string]*memoryConn{}}
}

func (m *memoryPlaces) conn(name string) *memoryConn {
	c := m.conns[name]
	if c == nil {
		c = &memoryConn{taken: map[string]time.Time{}, claims: map[string]time.Time{}}
		m.conns[name] = c
	}
	return c
}

func (m *memoryPlaces) Enter(_ context.Context, conn, token string, places int, person bool, ttl time.Duration) (time.Duration, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, now := m.conn(conn), m.now()
	if d := c.until.Sub(now); d > 0 {
		return d, true, nil
	}
	for _, m := range []map[string]time.Time{c.taken, c.claims} {
		for t, until := range m {
			if !until.After(now) {
				delete(m, t)
			}
		}
	}
	free, used := places, len(c.taken)
	if !person {
		free, used = BackgroundPlaces(places), used+len(c.claims)
	}
	if c.backoff > 0 {
		free = 1
	}
	if used >= free {
		if person {
			c.claims[token] = now.Add(ClaimTTL)
		}
		return PlaceRetry, false, nil
	}
	delete(c.claims, token)
	c.taken[token] = now.Add(ttl)
	return 0, false, nil
}

func (m *memoryPlaces) Renew(_ context.Context, conn, token string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.conn(conn); !c.taken[token].IsZero() {
		c.taken[token] = m.now().Add(ttl)
	}
	return nil
}

func (m *memoryPlaces) Leave(_ context.Context, conn, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.conn(conn).taken, token)
	delete(m.conn(conn).claims, token)
	return nil
}

func (m *memoryPlaces) Down(_ context.Context, conn string, ago, told time.Duration) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, now := m.conn(conn), m.now()
	told = min(told, HoldMax)
	if !now.Add(-ago).After(c.opened) && c.backoff > 0 {
		if asked := now.Add(told); asked.After(c.until) {
			c.until = asked
		}
		return max(c.until.Sub(now), PlaceRetry), nil
	}
	c.backoff = min(max(2*c.backoff, HoldMin), HoldMax)
	hold := max(c.backoff, told)
	c.until, c.opened = now.Add(hold), now
	return hold, nil
}

func (m *memoryPlaces) Up(_ context.Context, conn string, ago time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.conn(conn); m.now().Add(-ago).After(c.opened) {
		c.backoff, c.until, c.opened = 0, time.Time{}, time.Time{}
	}
	return nil
}
