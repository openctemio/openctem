package llm

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/metrics"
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

	// PlacesWithOneFree is from how many places on one stays free for people.
	// With fewer, half or all of the model would stand still for it: there a
	// person has the first claim on the next place instead.
	PlacesWithOneFree = 3

	// AnswersForOneMore is after how many answers in a row a connection that had
	// its places halved gets one back.
	AnswersForOneMore = 20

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
	if places >= PlacesWithOneFree {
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
	//
	// places is a chosen number, or Found(start): the connection finds it.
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
	// FailedOn notes that the provider failed on the call about a finding. itself:
	// it answered others since it failed on this one before, so it is this one and
	// not the provider. That stays so until an answer about it.
	FailedOn(ctx context.Context, conn, finding string) (itself bool, err error)
	// Up ends the hold: a call that began `ago`, after the last failure, was
	// answered. It forgets the failures of the call's finding ("" = none).
	Up(ctx context.Context, conn, finding string, ago time.Duration) error
	// Late notes that a call was not answered within its time limit, took. It halves
	// the places, as Adapt does, only when that is a sign of overload: two different
	// calls were late within LateWindow limits, and fewer than two others were
	// answered for each of them. call names the question: its next try is the same
	// one. Alone it changes nothing, and a round of answers it disturbed begins anew.
	Late(ctx context.Context, conn, call string, places int, took time.Duration) error
	// Adapt changes how many of its places a connection gets: half of them after
	// a refusal for overload (good = false), one
	// more after AnswersForOneMore answers in a row, never more than places. A
	// call that began before the last cut does not cut again, and neither does one
	// that began after the hold did: it was alone. A connection that
	// finds its number also tries more here (pace.go).
	Adapt(ctx context.Context, conn string, places int, good bool, ago time.Duration) error
	// Used counts the calls that run, and the places the connection gets now.
	Used(ctx context.Context, conn string, places int) (used, now int, err error)
}

// WaitError says that no call was made and when to ask again. It is not a
// failure of the run: nothing was sent and nothing was spent.
type WaitError struct {
	After time.Duration
	// Held: the connection is left alone after a failure.
	Held bool
	// Paused: an administrator stopped the AI work.
	Paused bool
}

func (e *WaitError) Error() string {
	why := "every place of the AI model is taken"
	switch {
	case e.Paused:
		why = "an administrator paused the AI work"
	case e.Held:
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

// inTurn reports a call from a reserved place: the queue makes those, and lets the
// organizations of a connection take turns.
func inTurn(ctx context.Context) bool {
	_, ok := ctx.Value(placeKey{}).(string)
	return ok
}

// placedProvider makes a call only from a place of its connection.
type placedProvider struct {
	Provider
	store  PlaceStore
	conn   string
	places int // as in PlaceStore.Enter
	// paused reports that an administrator stopped the work (nil: nobody can).
	paused func(ctx context.Context) (bool, error)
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
	finding, _ := ctx.Value(findingKey{}).(string)
	switch {
	case errors.Is(err, errOwnLimit), errors.Is(err, errNotSent):
		// Nothing was sent, so nothing was learned about the provider. One
		// organization past its own limit must not hold the connection it shares
		// with others.
	case errors.Is(err, ErrUnavailable), errors.Is(err, ErrRateLimited):
		if errors.Is(err, ErrRateLimited) {
			_ = p.store.Adapt(nctx, p.conn, p.places, false, time.Since(began))
		}
		if errors.Is(err, ErrUnavailable) && finding != "" {
			// It says nothing about the others: the connection is not held for it.
			if itself, ferr := p.store.FailedOn(nctx, p.conn, finding); ferr == nil && itself {
				return res, &downError{WaitError: WaitError{After: HoldMin}, cause: err, itself: true}
			}
		}
		hold, derr := p.store.Down(nctx, p.conn, time.Since(began), toldToWait(err))
		if derr != nil || hold <= 0 {
			hold = HoldMin
		}
		return res, &downError{WaitError: WaitError{After: hold, Held: true}, cause: err}
	case errors.Is(err, ErrTimeout), err == nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		// Also an answer nobody takes any more: it came after the limit.
		p.late(nctx, cmp.Or(finding, rand.Text()), time.Since(began))
	case answered(err):
		_ = p.store.Up(nctx, p.conn, finding, time.Since(began))
		_ = p.store.Adapt(nctx, p.conn, p.places, true, time.Since(began))
	}
	return res, err
}

// late tells the store. When it cannot say whether others were late too, the
// connection gets fewer places: that costs time, too many calls cost answers.
func (p *placedProvider) late(ctx context.Context, call string, took time.Duration) {
	if err := p.store.Late(ctx, p.conn, call, p.places, took); err != nil {
		_ = p.store.Adapt(ctx, p.conn, p.places, false, took)
	}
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
	cause  error
	itself bool
}

type findingKey struct{}

// WithFinding names the finding a call is about, so that a finding the provider
// always fails on is told from a provider that is away.
func WithFinding(ctx context.Context, finding string) context.Context {
	return context.WithValue(ctx, findingKey{}, finding)
}

// FailsOnItself reports a call that failed because the provider fails on its
// finding (WithFinding), again and again, while it answers others.
func FailsOnItself(err error) bool {
	var down *downError
	return errors.As(err, &down) && down.itself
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
	if p.paused != nil {
		if on, err := p.paused(ctx); err != nil {
			return nil, fmt.Errorf("%w: %w", &WaitError{After: PlaceRetry}, err)
		} else if on {
			return nil, &WaitError{After: HoldMax, Paused: true}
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
	metrics.AICallsInFlight.Inc()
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
			metrics.AICallsInFlight.Dec()
			lctx, lcancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer lcancel()
			_ = p.store.Leave(lctx, p.conn, token)
		})
	}
}

// PlacesOf is how many places of p's connection triage may use at once; 0
// without places.
func PlacesOf(p Provider) int {
	if pp, ok := p.(*placedProvider); ok {
		start, _ := PlaceRange(pp.places)
		return BackgroundPlaces(start)
	}
	return 0
}

// Usage is how a connection's places are used.
type Usage struct {
	// Places is what the connection gets when it is well; Now is what it gets at the
	// moment, less after late answers.
	Places, Now, Used int
}

// UsageOf reads the places of p's connection.
func UsageOf(ctx context.Context, p Provider) (Usage, bool) {
	pp, ok := p.(*placedProvider)
	if !ok {
		return Usage{}, false
	}
	used, now, err := pp.store.Used(ctx, pp.conn, pp.places)
	start, _ := PlaceRange(pp.places)
	return Usage{Places: max(start, now), Now: now, Used: used}, err == nil
}

// SetPlaces turns the places on; without a store only the minute limits apply.
func (f *Factory) SetPlaces(s PlaceStore) { f.places = s }

// SetPause lets an administrator stop the AI work: paused is asked before every
// call, with the connection and the organization of the call.
func (f *Factory) SetPause(paused func(ctx context.Context, conn, tenantID string) (bool, error)) {
	f.paused = paused
}

// placed is the outermost wrapper: a call that finds no place spends nothing of
// the minute limits.
func (f *Factory) placed(p Provider, err error, conn, tenantID string, places int) (Provider, error) {
	if err != nil || p == nil || f.places == nil {
		return p, err
	}
	out := &placedProvider{Provider: p, store: f.places, conn: conn, places: places}
	if f.paused != nil {
		out.paused = func(ctx context.Context) (bool, error) { return f.paused(ctx, conn, tenantID) }
	}
	return out, nil
}

// WithPlaces lets p make at most places calls at the same time on conn, together
// with every other provider of that connection on the same store.
func WithPlaces(p Provider, s PlaceStore, conn string, places int) Provider {
	return &placedProvider{Provider: p, store: s, conn: conn, places: places}
}

const (
	// InTimeKept is how many answers of a connection a store remembers the time of.
	InTimeKept = 64
	// LateWindow is how many time limits late calls count together.
	LateWindow = 2
)

// maxFailed is how many findings the provider failed on the store of one process
// remembers for a connection.
const maxFailed = 10_000

// memoryPlaces is the store of a single process (no Redis, tests).
type memoryPlaces struct {
	mu    sync.Mutex
	now   func() time.Time
	conns map[string]*memoryConn
}

type memoryConn struct {
	pace    pace                 // of a connection that finds its number
	taken   map[string]time.Time // token: until
	claims  map[string]time.Time // token of a person who waits: until
	until   time.Time
	opened  time.Time
	backoff time.Duration
	limit   int // places it gets now; 0 = all of them
	good    int
	cut     time.Time
	inTime  []time.Time          // the last answers, at most InTimeKept
	late    map[string]time.Time // calls that were not answered in time: when
	answers int
	failed  map[string]int // finding: how many answers there were when it failed last; -1 = it is this one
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
	start, _ := PlaceRange(places)
	finds := places < 0
	places = c.places(places)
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
		if finds && c.backoff == 0 {
			c.pace.waits(start, now)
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

func (m *memoryPlaces) Up(_ context.Context, conn, finding string, ago time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.conn(conn)
	delete(c.failed, finding)
	if c.inTime = append(c.inTime, m.now()); len(c.inTime) > InTimeKept {
		c.inTime = c.inTime[1:]
	}
	if m.now().Add(-ago).After(c.opened) {
		c.backoff, c.until, c.opened = 0, time.Time{}, time.Time{}
		c.answers++
	}
	return nil
}

func (m *memoryPlaces) Late(_ context.Context, conn, call string, places int, took time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, now := m.conn(conn), m.now()
	began := now.Add(-took)
	if c.backoff > 0 && began.After(c.opened) || c.cutSince(places, began) {
		return nil
	}
	if c.overload(call, now, now.Add(-LateWindow*took)) {
		c.halve(places, began, now)
	} else if start, _ := PlaceRange(places); places < 0 {
		c.pace.disturbed(start)
	}
	return nil
}

// cutSince reports a call that began before the last cut.
func (c *memoryConn) cutSince(places int, began time.Time) bool {
	if places < 0 {
		return !c.pace.cut.IsZero() && !began.After(c.pace.cut)
	}
	return c.limit > 0 && !began.After(c.cut)
}

// overload notes a late call and says whether those since from are a sign that the
// model has too much to do.
func (c *memoryConn) overload(call string, now, from time.Time) bool {
	if c.late == nil {
		c.late = map[string]time.Time{}
	}
	c.late[call] = now
	maps.DeleteFunc(c.late, func(_ string, at time.Time) bool { return !at.After(from) })
	answers := 0
	for _, at := range c.inTime {
		if at.After(from) {
			answers++
		}
	}
	return len(c.late) >= 2 && answers < min(2*len(c.late), InTimeKept)
}

// halve cuts the places, unless the call began before the last cut.
func (c *memoryConn) halve(places int, began, now time.Time) {
	if c.cutSince(places, began) {
		return
	}
	c.late = nil
	if start, _ := PlaceRange(places); places < 0 {
		c.pace.late(start, now)
		return
	}
	if c.limit == 0 || c.limit > places {
		c.limit = places
	}
	c.limit, c.good, c.cut = max(1, c.limit/2), 0, now
}

func (m *memoryPlaces) FailedOn(_ context.Context, conn, finding string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.conn(conn)
	if c.failed == nil || len(c.failed) >= maxFailed {
		c.failed = map[string]int{}
	}
	if before, again := c.failed[finding]; again && c.answers > before {
		c.failed[finding] = -1
		return true, nil
	}
	c.failed[finding] = c.answers
	return false, nil
}

func (m *memoryPlaces) Adapt(_ context.Context, conn string, places int, good bool, ago time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, now := m.conn(conn), m.now()
	if !good && c.backoff > 0 && now.Add(-ago).After(c.opened) {
		return nil // it was the one call of a held connection
	}
	if !good {
		c.halve(places, now.Add(-ago), now)
		return nil
	}
	if start, _ := PlaceRange(places); places < 0 {
		c.pace.answer(start, now)
		return nil
	}
	if c.limit > 0 {
		if c.good++; c.good >= AnswersForOneMore {
			c.limit, c.good = c.limit+1, 0
		}
		if c.limit >= places {
			c.limit = 0
		}
	}
	return nil
}

func (m *memoryPlaces) Used(_ context.Context, conn string, places int) (used, now int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.conn(conn)
	for _, until := range c.taken {
		if until.After(m.now()) {
			used++
		}
	}
	return used, c.places(places), nil
}

// places is how many the connection gets now.
func (c *memoryConn) places(places int) int {
	if start, _ := PlaceRange(places); places < 0 {
		return c.pace.places(start)
	}
	if c.limit > 0 {
		return min(places, c.limit)
	}
	return places
}
