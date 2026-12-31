// Package aicheck moves an AI check of many findings along
// (docs/specs/ai-check-findings.md): it prepares the findings, puts a portion of
// questions into the AI queue, gives the answers to equal findings, and makes
// the check stand still when it has to.
//
// Security: every step runs under the rights of the person who started the
// check, or of the administrator who took it over, as they are at that moment.
// Nothing here changes a finding.
package aicheck

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/safego"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// prepareAtOnce is how many findings are prepared in one step.
	prepareAtOnce = 200
	// prepareTogether is how many of them are prepared side by side, each with one
	// database connection of the 25 a replica has by default. Most of the time of
	// one goes into waiting for its reads.
	prepareTogether = 8
	// awayRetry is when a check asks again after the model did not answer.
	awayRetry = aicheckdom.AwayRetry
	// look is how often a check moves on.
	look = 5 * time.Second
)

// Rights answers what a person may do now. An error means unknown, never yes.
type Rights interface {
	// Holds: an active member with the permissions a check needs.
	Holds(ctx context.Context, tenant, person shared.ID) (bool, error)
	MayTriage(ctx context.Context, tenant, person, finding shared.ID) (bool, error)
}

// Describer says what would be sent for findings, or why nothing may be.
type Describer interface {
	Describe(ctx context.Context, tenant shared.ID, findings []shared.ID) ([]aicheckdom.Item, error)
}

// Place is where the organization's questions go now.
type Place = aicheckdom.Place

// Places reads the Place of an organization.
type Places interface {
	Place(ctx context.Context, tenant shared.ID) (Place, error)
}

// Prober asks the connection a small question without finding data.
type Prober interface {
	Answers(ctx context.Context, tenant shared.ID) (aicheckdom.Tried, error)
}

// What people are told about a check.
const (
	StandsStill = "stands_still"
	GoesOn      = "goes_on" // after the connection refused
	TrialWaits  = "trial_waits"
	Finished    = "finished"
	SlowNow     = "slow"
)

// News is one thing people are told about a check.
type News struct {
	What string
	Why  aicheckdom.Held
}

// Teller tells the person and the administrators.
type Teller interface {
	Tell(ctx context.Context, tenant, check shared.ID, n News)
}

// Engine moves checks along. Every step can be repeated, and two replicas can
// do the same one: the store lets one of them win.
type Engine struct {
	store    aicheckdom.Store
	rights   Rights
	describe Describer
	places   Places
	log      *logger.Logger
	teller   Teller
	groups   aicheckdom.Groups
	prober   Prober
	pmu      sync.Mutex
	probed   map[shared.ID]*probe
	spawn    func(func())
	now      func() time.Time
	wake     chan struct{}
	stop     context.CancelFunc
	wg       sync.WaitGroup
}

// NewEngine returns the engine of one replica.
func NewEngine(store aicheckdom.Store, rights Rights, describe Describer, places Places, log *logger.Logger) *Engine {
	e := &Engine{store: store, rights: rights, describe: describe, places: places, log: log.With("component", "ai-check"), probed: map[shared.ID]*probe{}, now: time.Now, wake: make(chan struct{}, 1)}
	e.spawn = func(f func()) {
		e.wg.Add(1)
		safego.Go(e.log, "ai-check:small-question", func() {
			defer e.wg.Done()
			f()
		})
	}
	return e
}

// SetNews wires who is told.
func (e *Engine) SetNews(t Teller) { e.teller = t }

// SetGroups wires what waits for people; without it a check never slows down.
func (e *Engine) SetGroups(g aicheckdom.Groups) { e.groups = g }

// SetProber wires the small question. Without it a question nobody can compare
// with another one stands for the connection.
func (e *Engine) SetProber(p Prober) { e.prober = p }

// SetSpawn replaces how a small question runs beside the steps.
func (e *Engine) SetSpawn(run func(func())) { e.spawn = run }

// SetClock replaces the clock.
func (e *Engine) SetClock(now func() time.Time) { e.now = now }

// Start runs the engine until Stop.
func (e *Engine) Start(ctx context.Context) {
	ctx, e.stop = context.WithCancel(ctx)
	e.wg.Add(1)
	safego.Go(e.log, "ai-check", func() {
		defer e.wg.Done()
		t := time.NewTicker(look)
		defer t.Stop()
		for {
			e.Round(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-e.wake:
			}
		}
	})
}

// Stop ends it. The next start goes on where this one was.
func (e *Engine) Stop() {
	if e.stop != nil {
		e.stop()
	}
	e.wg.Wait()
}

// Wake makes the engine look now.
func (e *Engine) Wake() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Round does one step of every check. The error of one holds up no other.
func (e *Engine) Round(ctx context.Context) {
	all, err := e.store.Working(ctx)
	if err != nil {
		e.log.Error("AI checks not read", "error", err)
		return
	}
	for _, w := range all {
		if ctx.Err() != nil {
			return
		}
		if err := e.Step(ctx, w); err != nil && !errors.Is(err, shared.ErrConflict) && !errors.Is(err, shared.ErrNotFound) {
			e.log.Error("AI check: step failed", "error", err, "check_id", w.Check.String())
		}
	}
}

// Step moves one check along.
func (e *Engine) Step(ctx context.Context, w aicheckdom.Working) error {
	switch w.State {
	case aicheckdom.StatePreparing:
		return e.prepare(ctx, w)
	case aicheckdom.StateLine:
		return e.store.NextInLine(ctx, w.Tenant)
	}
	s, err := e.store.Get(ctx, w.Tenant, w.Check)
	if err != nil {
		return err
	}
	// SECURITY: before an answer is given to anything. Whoever may do nothing
	// here any more gets no answer and asks nothing.
	holds := false
	if !s.Runner.IsZero() {
		if holds, err = e.rights.Holds(ctx, s.Tenant, s.Runner); err != nil {
			return err
		}
	}
	if !holds {
		return e.hold(ctx, s, aicheckdom.HeldNoAccess)
	}
	why, err := e.settle(ctx, s)
	if err != nil {
		return err
	}
	if s.State != aicheckdom.StateTrial && s.State != aicheckdom.StateRunning {
		return nil
	}
	if done, err := e.finished(ctx, s); err != nil || done {
		return err
	}
	place, err := e.places.Place(ctx, s.Tenant)
	if err != nil {
		return err
	}
	if place.SavedAt.After(e.now()) { // the clock was set back since: it says nothing yet
		place.SavedAt = time.Time{}
	}
	if s, err = e.store.Get(ctx, s.Tenant, s.ID); err != nil {
		return err
	}
	if why == "" {
		if why, err = e.standsStill(ctx, s, place); err != nil {
			return err
		}
	}
	if why != "" {
		return e.hold(ctx, s, why)
	}
	if s.Held != "" {
		went, err := e.goOn(ctx, s, place)
		if err != nil || !went {
			return err
		}
		if s, err = e.store.Get(ctx, s.Tenant, s.ID); err != nil {
			return err
		}
	}
	if place.Paused || !s.Hours.Open(e.now()) {
		return nil
	}
	if s.Connection == "" {
		if err := e.store.SetConnection(ctx, s.Tenant, s.ID, place.Fingerprint); err != nil {
			return err
		}
	}
	most, err := e.pace(ctx, s)
	if err != nil {
		return err
	}
	_, err = e.store.Ask(ctx, s.Tenant, s.ID, place.Connection, most)
	return err
}

// goOn continues a check that can go on without a person, when it is time.
func (e *Engine) goOn(ctx context.Context, s *aicheckdom.Stored, place Place) (bool, error) {
	refused := s.AsksFirst()
	saved := refused && s.HeldSince != nil && place.SavedAt.After(*s.HeldSince) // it may have been put right
	if next := s.NextTry(); !s.ContinuesByItself() || next != nil && e.now().Before(*next) && !saved {
		return false, nil
	}
	if refused {
		if place.Paused || !s.Hours.Open(e.now()) {
			return false, nil
		}
		if again, err := e.answersAgain(ctx, s, place); err != nil || !again {
			return false, err
		}
		if err := e.store.SetCareful(ctx, s.Tenant, s.ID, true); err != nil {
			return false, err
		}
	}
	if _, err := e.store.Change(ctx, s.Tenant, s.ID, (*aicheckdom.Check).GoOn); err != nil {
		return false, err
	}
	return true, nil
}

// answersAgain asks a connection that refused the small question, once for all
// checks that use it. SECURITY: only after everything that may stop the check was
// read: the rights, the AI switch, the budget, the connection of the trial. All
// of it is read again before the check goes on, for the answer can take minutes.
func (e *Engine) answersAgain(ctx context.Context, s *aicheckdom.Stored, place Place) (bool, error) {
	if e.prober == nil || s.HeldSince == nil {
		return false, nil
	}
	now := e.now().Truncate(time.Microsecond) // as the database keeps it
	t, err := e.store.TakeTry(ctx, place.Connection, now, now.Add(cmp.Or(place.AskTime, askTime)), *s.HeldSince, place.SavedAt)
	if err != nil || t.Answered {
		return t.Answered, err
	}
	if s.TryAt == nil || !s.TryAt.Equal(t.Next) {
		if err := e.store.SetTryAt(ctx, s.Tenant, s.ID, t.Next); err != nil {
			return false, err
		}
	}
	switch {
	case t.Take:
		// The other checks go on meanwhile.
		e.spawn(func() { e.try(ctx, s.Tenant, s.ID, place.Connection, now) })
	case t.Away:
		return false, e.turn(ctx, s, aicheckdom.HeldAway)
	case t.Refused:
		return false, e.turn(ctx, s, aicheckdom.HeldProvider)
	}
	return false, nil
}

// askTime is how long a small question may take when the place does not say.
const askTime = 5 * time.Minute

// try asks the small question and has the check look at what it said. When it never
// ends here (a panic, a server that dies), the next check asks after AskTime.
func (e *Engine) try(ctx context.Context, tenant, check shared.ID, connection string, taken time.Time) {
	said, err := e.prober.Answers(ctx, tenant)
	again := said.Again()
	if err != nil { // also when the server stops: the next one asks soon
		e.log.Error("AI check: small question failed", "error", err, "check_id", check.String())
		said, again = aicheckdom.Tried{}, probeAgain
	}
	ctx, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer done()
	if err := e.store.Tried(ctx, connection, taken, said, e.now().Add(again)); err != nil {
		e.log.Error("AI check: small question not stored", "error", err, "check_id", check.String())
		return
	}
	if err := e.store.SetTryAt(ctx, tenant, check, e.now().Truncate(time.Microsecond)); err != nil {
		e.log.Error("AI check: next try not stored", "error", err, "check_id", check.String())
	}
	e.Wake()
}

// turn changes the reason of a check that asks first. People hear once that nobody
// answers there; that it refuses they have heard.
func (e *Engine) turn(ctx context.Context, s *aicheckdom.Stored, why aicheckdom.Held) error {
	turned := false
	if err := e.change(ctx, s, News{What: StandsStill, Why: why}, func(c *aicheckdom.Check) (bool, error) {
		turned = c.Turn(why)
		return turned && why == aicheckdom.HeldAway, nil
	}); err != nil || !turned || why != aicheckdom.HeldAway {
		return err
	}
	return e.store.SetCareful(ctx, s.Tenant, s.ID, true)
}

// pace gives how many questions may wait at once: few while hundreds of groups
// wait for people, who would not get to them, and while the model is not steady.
func (e *Engine) pace(ctx context.Context, s *aicheckdom.Stored) (int, error) {
	most, err := e.paceForPeople(ctx, s)
	switch {
	case err != nil:
		return 0, err
	case s.Unsteady && aicheckdom.Steady(s.LastEnds):
		return most, e.store.SetCareful(ctx, s.Tenant, s.ID, false)
	case s.Careful:
		return min(most, aicheckdom.FewPortion), nil
	}
	return most, nil
}

func (e *Engine) paceForPeople(ctx context.Context, s *aicheckdom.Stored) (int, error) {
	// Where nobody can decide groups from the check, none of them waits for it.
	if e.groups == nil || s.State != aicheckdom.StateRunning || !s.Prepare {
		return aicheckdom.Portion, nil
	}
	waiting, err := e.groups.GroupsWaiting(ctx, s.Tenant, s.ID)
	if err != nil {
		return 0, err
	}
	most, slow := aicheckdom.Pace(waiting, s.Slow)
	if slow == s.Slow {
		return most, nil
	}
	if err := e.store.SetSlow(ctx, s.Tenant, s.ID, slow); err != nil {
		return 0, err
	}
	if slow && e.teller != nil {
		e.teller.Tell(ctx, s.Tenant, s.ID, News{What: SlowNow})
	}
	return most, nil
}

// prepare describes the next findings; after the last one the check is ready.
func (e *Engine) prepare(ctx context.Context, w aicheckdom.Working) error {
	s, err := e.store.Get(ctx, w.Tenant, w.Check)
	if err != nil {
		return err
	}
	place, err := e.places.Place(ctx, w.Tenant)
	if err != nil {
		return err
	}
	// All of it goes by one setting, also when that changes in between.
	if place.Fingerprint != "" && place.Fingerprint != s.PreparedWith {
		if err := e.store.PrepareWith(ctx, w.Tenant, w.Check, place.Fingerprint); err != nil {
			return err
		}
	}
	next, err := e.store.Unprepared(ctx, w.Tenant, w.Check, prepareAtOnce)
	if err != nil {
		return err
	}
	if len(next) == 0 {
		if !s.Again && place.Fingerprint != "" {
			if err := e.store.Reuse(ctx, w.Tenant, w.Check, place.Fingerprint); err != nil {
				return err
			}
		}
		return e.store.Ready(ctx, w.Tenant, w.Check)
	}
	items, err := e.prepared(ctx, s, next)
	if err != nil {
		return err
	}
	if err := e.store.Prepare(ctx, w.Tenant, w.Check, items); err != nil {
		return err
	}
	e.Wake() // the next ones now; after an error only at the next look
	return nil
}

// prepared describes findings side by side. SECURITY: each only after the
// rights to it. What is not known about one of them is an error of them all.
func (e *Engine) prepared(ctx context.Context, s *aicheckdom.Stored, findings []shared.ID) ([]aicheckdom.Item, error) {
	items := make([]aicheckdom.Item, len(findings))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(prepareTogether)
	for i, f := range findings {
		g.Go(func() (err error) {
			if panicked := safego.Run(e.log, "ai-check-prepare", func() { items[i], err = e.item(ctx, s, f) }); panicked != nil {
				return panicked
			}
			return err
		})
	}
	return items, g.Wait()
}

func (e *Engine) item(ctx context.Context, s *aicheckdom.Stored, finding shared.ID) (aicheckdom.Item, error) {
	may, err := e.may(ctx, s, finding)
	if err != nil {
		return aicheckdom.Item{}, err
	}
	if !may {
		return aicheckdom.Item{Finding: finding, LeftOut: aicheckdom.LeftOutNoAccess}, nil
	}
	described, err := e.described(ctx, s.Tenant, []shared.ID{finding})
	it := described[finding]
	if err == nil && it.LeftOut == "" && it.NoGround == aicheckdom.GroundNotRecorded && !s.WithoutProof {
		it.LeftOut = aicheckdom.LeftOutNothingRecorded
		if it.Kind == "code" {
			it.LeftOut = aicheckdom.LeftOutNoCode
		}
	}
	return it, err
}

func (e *Engine) may(ctx context.Context, s *aicheckdom.Stored, finding shared.ID) (bool, error) {
	if s.Runner.IsZero() {
		return false, nil
	}
	return e.rights.MayTriage(ctx, s.Tenant, s.Runner, finding)
}

// described gives every finding an item: one that nobody described was closed
// or deleted meanwhile.
func (e *Engine) described(ctx context.Context, tenant shared.ID, findings []shared.ID) (map[shared.ID]aicheckdom.Item, error) {
	out := make(map[shared.ID]aicheckdom.Item, len(findings))
	for _, f := range findings {
		out[f] = aicheckdom.Item{Finding: f, LeftOut: aicheckdom.LeftOutClosed}
	}
	items, err := e.describe.Describe(ctx, tenant, findings)
	if err != nil {
		return nil, fmt.Errorf("describe findings: %w", err)
	}
	for _, it := range items {
		if _, asked := out[it.Finding]; asked {
			out[it.Finding] = it
		}
	}
	return out, nil
}

// settle takes the ends of questions, and says whether one of them makes the
// check stand still.
func (e *Engine) settle(ctx context.Context, s *aicheckdom.Stored) (why aicheckdom.Held, err error) {
	ended, err := e.store.Ended(ctx, s.Tenant, s.ID)
	if err != nil {
		return "", err
	}
	model := s.Model
	var doubts []doubt
	answered := false
	for _, q := range ended {
		out := aicheckdom.Settled{Question: q}
		switch {
		case q.Done && model != "" && q.Model != "" && q.Model != model:
			// SECURITY: people judged the answers of another model.
			out.Outcome, why = aicheckdom.NotAsked, aicheckdom.HeldChanged
		case q.Done && q.Verdict == "":
			out.Outcome = aicheckdom.NotAsked // a run without the answer of a check
		case q.Done && q.Why == aicheckdom.WhyNoAnswer:
			out.Outcome = aicheckdom.Failed // nobody could read it: nothing was checked
		case q.Done:
			if err := e.answer(ctx, s, &out); err != nil {
				return "", err
			}
			if model == "" {
				model = q.Model
			}
			answered = true
		default:
			end := EndOf(q.Code)
			// A page in place of an answer, to one text and not to others: a filter.
			page := q.Code == aitriage.FailNotAnAIAnswer && q.Refused+q.Strikes > 0
			if end.Doubt || page {
				doubts = append(doubts, doubt{q, end})
				continue
			}
			out.Outcome = end.Outcome
			if why == "" {
				why = end.Held
			}
			if err := e.whoIsLeft(ctx, s, &out, end.LeftOut); err != nil {
				return "", err
			}
		}
		if err := e.store.Settle(ctx, s.Tenant, s.ID, out); err != nil {
			return "", err
		}
	}
	if answered && s.Refusing && s.Held == "" {
		if err := e.change(ctx, s, News{What: GoesOn}, func(c *aicheckdom.Check) (bool, error) {
			was := c.Refusing
			c.Refusing = false
			return was, nil
		}); err != nil {
			return "", err
		}
	}
	if len(doubts) == 0 {
		return why, nil
	}
	because, err := e.judge(ctx, s, doubts, answered)
	if why == "" {
		why = because
	}
	return why, err
}

// answer decides, for each finding of a question, whether the answer is its
// own. SECURITY: with the rights and the content of this moment.
func (e *Engine) answer(ctx context.Context, s *aicheckdom.Stored, out *aicheckdom.Settled) error {
	out.Outcome, out.Reason = aicheckdom.Answered, aicheckdom.ReasonKey(out.Question.Quote)
	members, err := e.store.Members(ctx, s.Tenant, out.Question.ID)
	if err != nil {
		return err
	}
	out.LeftOut = map[shared.ID]string{}
	open := make([]shared.ID, 0, len(members))
	for _, m := range members {
		may, err := e.may(ctx, s, m.Finding)
		if err != nil {
			return err
		}
		if may {
			open = append(open, m.Finding)
		} else {
			out.LeftOut[m.Finding] = aicheckdom.LeftOutNoAccess
		}
	}
	if len(open) == 0 {
		return nil
	}
	now, err := e.described(ctx, s.Tenant, open)
	if err != nil {
		return err
	}
	for _, m := range members {
		it, asked := now[m.Finding]
		switch {
		case !asked:
		case it.LeftOut != "":
			out.LeftOut[m.Finding] = it.LeftOut
		case it.Input != m.Input:
			out.Apart = append(out.Apart, aicheckdom.Member{Finding: m.Finding, Input: it.Input})
		default:
			out.Answered = append(out.Answered, m.Finding)
		}
	}
	return nil
}

// whoIsLeft leaves out the finding a question was asked with, when the run
// ended because of it. An equal one is asked in its place, unless the text they
// share is too large.
func (e *Engine) whoIsLeft(ctx context.Context, s *aicheckdom.Stored, out *aicheckdom.Settled, why string) error {
	if why == "" {
		return nil
	}
	members, err := e.store.Members(ctx, s.Tenant, out.Question.ID)
	if err != nil {
		return err
	}
	out.LeftOut = map[shared.ID]string{}
	for _, m := range members {
		if m.Finding == out.Question.Finding || why == aicheckdom.LeftOutTooLarge {
			out.LeftOut[m.Finding] = why
		}
	}
	return nil
}

// standsStill looks for a reason to ask nothing now.
func (e *Engine) standsStill(ctx context.Context, s *aicheckdom.Stored, place Place) (aicheckdom.Held, error) {
	switch {
	case s.NotOpened:
		return aicheckdom.HeldNotOpened, nil
	case place.Held != "":
		return place.Held, nil
	case s.Connection != "" && s.Connection != place.Fingerprint:
		return aicheckdom.HeldChanged, nil
	case s.UsedTokens >= s.LimitTokens:
		return aicheckdom.HeldLimit, nil
	case s.FirstPartDone():
		return aicheckdom.HeldFirst, nil
	case s.Held != "": // it is known why
		return "", nil
	}
	newest, err := e.store.Newest(ctx, s.Tenant, s.ID)
	if err != nil {
		return "", err
	}
	return aicheckdom.HoldAfter(newest), nil
}

// hold makes the check stand still, and tells people once.
func (e *Engine) hold(ctx context.Context, s *aicheckdom.Stored, why aicheckdom.Held) error {
	if s.State != aicheckdom.StateTrial && s.State != aicheckdom.StateRunning {
		return nil
	}
	stood, refusing := false, false
	if err := e.change(ctx, s, News{What: StandsStill, Why: why}, func(c *aicheckdom.Check) (bool, error) {
		was := c.Held
		refusing = c.Refusing
		err := c.Hold(why)
		stood = c.Held != was
		// People heard that the connection refuses, and it has answered nothing since.
		return stood && (why != aicheckdom.HeldProvider || !refusing), err
	}); err != nil || !stood {
		return err
	}
	switch why {
	case aicheckdom.HeldAway:
		if refusing { // it asks first
			if err := e.store.SetTryAt(ctx, s.Tenant, s.ID, e.now().Add(awayRetry)); err != nil {
				return err
			}
		}
		return e.store.SetCareful(ctx, s.Tenant, s.ID, true)
	case aicheckdom.HeldProvider:
		wait := aicheckdom.RefusedRetry
		if refusing { // it takes the small question and none of the findings
			wait = aicheckdom.KeyRetry
		}
		return e.store.SetTryAt(ctx, s.Tenant, s.ID, e.now().Add(wait))
	}
	return nil
}

// finished ends the trial or the check when every question of it has ended.
func (e *Engine) finished(ctx context.Context, s *aicheckdom.Stored) (bool, error) {
	c, err := e.store.Counts(ctx, s.Tenant, s.ID)
	if err != nil {
		return false, err
	}
	switch {
	case s.State == aicheckdom.StateTrial && c.TrialWaiting+c.TrialAsked == 0:
		return true, e.change(ctx, s, News{What: TrialWaits}, func(c *aicheckdom.Check) (bool, error) {
			return true, c.TrialAnswered(c.TrialLeft)
		})
	case s.State == aicheckdom.StateRunning && c.Waiting+c.InQueue == 0:
		if err := e.change(ctx, s, News{What: Finished}, func(c *aicheckdom.Check) (bool, error) { return true, c.Finish() }); err != nil {
			return true, err
		}
		return true, e.store.NextInLine(ctx, s.Tenant)
	}
	return false, nil
}

// change applies a step and tells people when it was this replica that did it.
func (e *Engine) change(ctx context.Context, s *aicheckdom.Stored, n News, step func(*aicheckdom.Check) (bool, error)) error {
	tell := false
	if _, err := e.store.Change(ctx, s.Tenant, s.ID, func(c *aicheckdom.Check) (err error) {
		tell, err = step(c)
		return err
	}); err != nil {
		return err
	}
	// Tried again every few minutes, and told once.
	if tell && e.teller != nil && (n.Why != aicheckdom.HeldAway || !s.Unsteady) {
		e.teller.Tell(ctx, s.Tenant, s.ID, n)
	}
	return nil
}

// End is what a run that ended without an answer means for its check.
type End struct {
	Outcome aicheckdom.Outcome
	// Held: the check stands still at once.
	Held aicheckdom.Held
	// LeftOut: the finding of the run is not asked again.
	LeftOut string
	// Doubt: it can be the connection or this one question. Outcome and Held hold
	// when it is the connection.
	Doubt bool
}

// EndOf reads the failure code of a run. An unknown code is a failure: the
// question is asked once more, and then goes to a person.
func EndOf(code string) End {
	switch code {
	case aitriage.FailCanceled, aitriage.FailJoinedOther, aitriage.FailEnqueue, "":
		return End{Outcome: aicheckdom.NotAsked}
	case aitriage.FailWaitedTooLong, aitriage.FailRateLimited:
		return End{Outcome: aicheckdom.NotAsked, Held: aicheckdom.HeldAway}
	// The last two are faults of the platform itself, and say nothing about the
	// answers of the model.
	case aitriage.FailUnavailable, aitriage.FailTimeout, aitriage.FailInternal, aitriage.FailStuck:
		return End{Outcome: aicheckdom.NotAsked, Held: aicheckdom.HeldAway, Doubt: true}
	case aitriage.FailNotSupported, aitriage.FailAccessDenied: // a filter in front of the model can refuse one text
		return End{Outcome: aicheckdom.Refused, Doubt: true}
	case aitriage.FailBudgetExhausted, aitriage.FailOwnLimit, aitriage.FailTokenLimit, aitriage.FailBudgetUnavailable:
		return End{Outcome: aicheckdom.NotAsked, Held: aicheckdom.HeldBudget}
	case aitriage.FailAIDisabled, aitriage.FailUseCaseOff, aitriage.FailNotConfigured:
		return End{Outcome: aicheckdom.NotAsked, Held: aicheckdom.HeldNotAllowed}
	case aitriage.FailAuth, aitriage.FailQuota, aitriage.FailModelNotAvailable, aitriage.FailPlatformModelNotAvailable,
		aitriage.FailWrongAddress, aitriage.FailNotAnAIAnswer, aitriage.FailCertificate:
		return End{Outcome: aicheckdom.Refused}
	case aitriage.FailRequesterGone:
		return End{Outcome: aicheckdom.NotAsked, LeftOut: aicheckdom.LeftOutNoAccess}
	case aitriage.FailPolicyRestricted:
		return End{Outcome: aicheckdom.NotAsked, LeftOut: aicheckdom.LeftOutPolicy}
	case aitriage.FailNothingToSend:
		return End{Outcome: aicheckdom.NotAsked, LeftOut: aicheckdom.LeftOutNothing}
	case aitriage.FailInputTooLarge:
		return End{Outcome: aicheckdom.NotAsked, LeftOut: aicheckdom.LeftOutTooLarge}
	case aitriage.FailFindingNotAvailable:
		return End{Outcome: aicheckdom.NotAsked, LeftOut: aicheckdom.LeftOutClosed}
	}
	return End{Outcome: aicheckdom.Failed}
}
