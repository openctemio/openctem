package aicheck

import (
	"context"
	"errors"
	"fmt"
	"time"

	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Scoped tells which findings a data scope holds.
type Scoped interface {
	FilterFindings(ctx context.Context, scope *shared.DataScope, findings []shared.ID) (func(shared.ID) bool, error)
	// FilterFindingCampaigns refuses the pentest findings of campaigns the
	// request's caller is not in.
	FilterFindingCampaigns(ctx context.Context, tenant shared.ID, findings []shared.ID) (func(shared.ID) bool, error)
}

// Budgets tells what is left of an organization's month; nil without a limit.
type Budgets interface {
	Month(ctx context.Context, tenant shared.ID) (*aicheckdom.Month, error)
}

// Cost is what a check will still take, and whether there is enough for it.
type Cost struct {
	aicheckdom.Estimate
	// WithoutGround are findings that cannot end as a likely false positive.
	WithoutGround []aicheckdom.KindWithoutGround
	// Month is nil without a limit.
	Month *aicheckdom.Month
	// BudgetShort is how many tokens the month lacks for the check, LimitShort how
	// many the check's own limit lacks once it is set. 0: enough.
	BudgetShort, LimitShort int64
	// Fits: neither its own limit nor the month ends before it does.
	Fits bool
}

// Checks is what people do with a check: start, judge, pause, go on.
type Checks struct {
	store  aicheckdom.Store
	reads  aicheckdom.Reads
	scoped Scoped
	wake   func()
	budget Budgets
	places Places
}

// NewChecks returns the service. wake makes the worker look at once.
func NewChecks(store aicheckdom.Store, reads aicheckdom.Reads, scoped Scoped, wake func()) *Checks {
	return &Checks{store: store, reads: reads, scoped: scoped, wake: wake}
}

// SetBudgets wires the month's budget.
func (k *Checks) SetBudgets(b Budgets) { k.budget = b }

// SetPlaces wires where the questions go now.
func (k *Checks) SetPlaces(p Places) { k.places = p }

// Pace is how a check moves.
type Pace struct {
	// SecondsLeft is the working time left, Basis what it was measured by; nil when
	// it does not work now or nothing was measured.
	SecondsLeft *int64
	Basis       string
	// PerMinute is the speed of the last hour; 0: not measured, or not asking now.
	PerMinute int
	// LastAnswer is when it last got one, also while it stands still.
	LastAnswer *time.Time
	// HoursOpenAt is when it asks again while it waits for its hours; nil otherwise.
	HoursOpenAt *time.Time
}

// Pace says how a check moves.
func (k *Checks) Pace(ctx context.Context, tenant shared.ID, s *aicheckdom.Stored) (p Pace, err error) {
	switch s.State {
	case aicheckdom.StateReady, aicheckdom.StateTrial, aicheckdom.StateReview, aicheckdom.StateRunning:
	default:
		return p, nil
	}
	connection := s.Connection
	if connection == "" && k.places != nil {
		place, err := k.places.Place(ctx, tenant)
		if err != nil {
			return p, err
		}
		connection = place.Fingerprint
	}
	speed, err := k.reads.Speed(ctx, tenant, s.ID, connection)
	if err != nil {
		return p, err
	}
	if !speed.LastAnswer.IsZero() {
		p.LastAnswer = &speed.LastAnswer
	}
	if s.Held != "" {
		return p, nil
	}
	p.SecondsLeft, p.Basis = speed.TimeLeft()
	asks := s.State == aicheckdom.StateTrial || s.State == aicheckdom.StateRunning
	switch now := time.Now(); {
	case !asks:
	case s.Hours.Open(now):
		p.PerMinute = speed.PerMinute()
	default:
		next := s.Hours.Next(now)
		p.HoursOpenAt = &next
	}
	return p, nil
}

// Cost says what the check will still take.
func (k *Checks) Cost(ctx context.Context, c Caller, check shared.ID) (out Cost, err error) {
	s, err := readable(ctx, k.store, c, check)
	if err != nil {
		return out, err
	}
	if out.Estimate, err = k.reads.Estimate(ctx, c.Tenant, check); err != nil {
		return out, err
	}
	if out.WithoutGround, err = k.reads.WithoutGround(ctx, c.Tenant, check, c.Scope); err != nil {
		return out, err
	}
	if s.LimitTokens > 0 {
		out.LimitShort = max(out.Tokens-max(s.LimitTokens-s.UsedTokens, 0), 0)
	}
	if k.budget != nil {
		if out.Month, err = k.budget.Month(ctx, c.Tenant); err != nil {
			return out, err
		}
	}
	if out.Month != nil {
		out.BudgetShort = max(out.Tokens-out.Month.Left, 0)
	}
	out.Fits = s.LimitTokens > 0 && out.LimitShort == 0 && out.BudgetShort == 0
	return out, nil
}

// ErrKindNotGood: the trial did not go well for one of the kinds.
var ErrKindNotGood = fmt.Errorf("%w: the trial does not allow one of these kinds of findings", shared.ErrValidation)

func runs(s *aicheckdom.Stored, c Caller) bool { return !c.Person.IsZero() && s.Runner == c.Person }

// readable loads a check for a person who may see it: who started it or runs it
// now, and administrators. For everybody else there is none.
func readable(ctx context.Context, store aicheckdom.Store, c Caller, check shared.ID) (*aicheckdom.Stored, error) {
	s, err := store.Get(ctx, c.Tenant, check)
	if err != nil {
		return nil, err
	}
	if !c.Admin && !runs(s, c) && (c.Person.IsZero() || s.StartedBy != c.Person) {
		return nil, shared.ErrNotFound
	}
	return s, nil
}

// mine is readable for what only the person whose rights hold may do. Doing it
// shows that they are there.
func (k *Checks) mine(ctx context.Context, c Caller, check shared.ID) (*aicheckdom.Stored, error) {
	s, err := readable(ctx, k.store, c, check)
	if err != nil {
		return nil, err
	}
	if !runs(s, c) {
		return nil, shared.ErrForbidden
	}
	return s, k.store.Seen(ctx, c.Tenant, check)
}

// Opened notes that a person has opened the page of the check. Only who may run
// it counts: without one of them it stands still after three days.
// An estimate that went by other AI settings is made again.
func (k *Checks) Opened(ctx context.Context, c Caller, check shared.ID) error {
	s, err := readable(ctx, k.store, c, check)
	if err != nil {
		return err
	}
	if !c.MayAsk || c.ByAutomation {
		return nil
	}
	if err := k.store.Seen(ctx, c.Tenant, check); err != nil {
		return err
	}
	if _, err := k.preparedAnew(ctx, s); err != nil && !errors.Is(err, aicheckdom.ErrNotNow) {
		return err
	}
	return nil
}

// preparedAnew prepares a check again that nobody has started, when what may be
// sent is not what its estimate went by.
func (k *Checks) preparedAnew(ctx context.Context, s *aicheckdom.Stored) (bool, error) {
	if k.places == nil || s.State != aicheckdom.StateReady {
		return false, nil
	}
	p, err := k.places.Place(ctx, s.Tenant)
	if err != nil || p.Fingerprint == "" || p.Fingerprint == s.PreparedWith {
		return false, err
	}
	if err := k.store.PrepareWith(ctx, s.Tenant, s.ID, p.Fingerprint); err != nil {
		return false, err
	}
	k.wake()
	return true, nil
}

// Create stores a check of these findings. notFound counts those the person may
// not open, or that do not exist.
func (k *Checks) Create(ctx context.Context, c Caller, n aicheckdom.New, findings []shared.ID) (id shared.ID, notFound int, err error) {
	if n.LimitTokens < 0 {
		return id, 0, fmt.Errorf("%w: a limit of tokens is not negative", shared.ErrValidation)
	}
	if k.places != nil {
		// Where AI may not be used, a check could never ask. One that only has to
		// wait can be made.
		p, err := k.places.Place(ctx, c.Tenant)
		if err != nil {
			return id, 0, err
		}
		if p.Held == aicheckdom.HeldNotAllowed {
			return id, 0, aicheckdom.ErrNotAvailable
		}
	}
	may, err := k.scoped.FilterFindings(ctx, c.Scope, findings)
	if err != nil {
		return id, 0, err
	}
	opens, err := k.scoped.FilterFindingCampaigns(ctx, c.Tenant, findings)
	if err != nil {
		return id, 0, err
	}
	seen := make(map[shared.ID]bool, len(findings))
	open := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		if !seen[f] && may(f) && opens(f) {
			open = append(open, f)
		}
		seen[f] = true
	}
	if len(open) == 0 {
		return id, 0, shared.ErrNotFound
	}
	n.ID, n.Tenant, n.Person = shared.NewID(), c.Tenant, c.Person
	known, err := k.store.Create(ctx, n, open)
	if err != nil {
		return id, 0, err
	}
	k.wake()
	return n.ID, len(seen) - known, nil
}

// List names the caller's checks; an administrator's list has all.
func (k *Checks) List(ctx context.Context, c Caller, limit, offset int) ([]aicheckdom.Listed, int, error) {
	person := c.Person
	if c.Admin {
		person = shared.ID{}
	} else if person.IsZero() {
		return nil, 0, shared.ErrForbidden
	}
	return k.reads.List(ctx, c.Tenant, person, limit, offset)
}

// Get gives a check and the numbers of the findings the caller may open.
func (k *Checks) Get(ctx context.Context, c Caller, check shared.ID) (*aicheckdom.Stored, aicheckdom.Counts, error) {
	s, err := readable(ctx, k.store, c, check)
	if err != nil {
		return nil, aicheckdom.Counts{}, err
	}
	n, err := k.reads.CountsFor(ctx, c.Tenant, check, c.Scope)
	return s, n, err
}

// Unanswered lists the findings the caller may open that got no answer.
func (k *Checks) Unanswered(ctx context.Context, c Caller, check shared.ID, reason string, limit, offset int) ([]aicheckdom.Unanswered, int, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return nil, 0, err
	}
	return k.reads.Unanswered(ctx, c.Tenant, check, c.Scope, reason, limit, offset)
}

// Update changes the level, the limit or the hours, and before the start whether
// findings of which nothing is recorded are asked too.
func (k *Checks) Update(ctx context.Context, c Caller, check shared.ID, s aicheckdom.Settings) error {
	if _, err := k.mine(ctx, c, check); err != nil {
		return err
	}
	if err := k.reads.Set(ctx, c.Tenant, check, s); err != nil {
		return err
	}
	k.wake()
	return nil
}

// Start begins the trial, or puts the check in line.
func (k *Checks) Start(ctx context.Context, c Caller, check shared.ID) error {
	s, err := k.mine(ctx, c, check)
	if err != nil {
		return err
	}
	if s.LimitTokens <= 0 {
		return aicheckdom.ErrNoLimit
	}
	if anew, err := k.preparedAnew(ctx, s); err != nil {
		return err
	} else if anew {
		return aicheckdom.ErrPreparedAnew
	}
	if _, err := k.store.Start(ctx, c.Tenant, check); err != nil {
		return err
	}
	k.wake()
	return nil
}

// Trial lists the findings a person judges first.
func (k *Checks) Trial(ctx context.Context, c Caller, check shared.ID) ([]aicheckdom.TrialItem, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return nil, err
	}
	return k.reads.Trial(ctx, c.Tenant, check, c.Scope)
}

// Judge takes the person's own answer and gives the AI's.
func (k *Checks) Judge(ctx context.Context, c Caller, check, finding shared.ID, v aicheckdom.Verdict) (aicheckdom.Decided, error) {
	if v != aicheckdom.Real && v != aicheckdom.LikelyFalsePositive && v != aicheckdom.CannotTell {
		return aicheckdom.Decided{}, fmt.Errorf("%w: no such answer", shared.ErrValidation)
	}
	if _, err := k.mine(ctx, c, check); err != nil {
		return aicheckdom.Decided{}, err
	}
	trial, err := k.reads.Trial(ctx, c.Tenant, check, c.Scope)
	if err != nil {
		return aicheckdom.Decided{}, err
	}
	for _, t := range trial {
		if t.Finding == finding {
			return k.store.Judge(ctx, c.Tenant, check, finding, c.Person, v)
		}
	}
	return aicheckdom.Decided{}, shared.ErrNotFound
}

// Enlarge asks a few more findings of the kind before the person decides about
// the rest.
func (k *Checks) Enlarge(ctx context.Context, c Caller, check shared.ID, kind string) error {
	if _, err := k.mine(ctx, c, check); err != nil {
		return err
	}
	if err := k.reads.Enlarge(ctx, c.Tenant, check, kind); err != nil {
		return err
	}
	k.wake()
	return nil
}

// AtIt says where the checks stand with a finding. SECURITY: it names the check
// only to who may open it.
func (k *Checks) AtIt(ctx context.Context, c Caller, finding shared.ID) (aicheckdom.At, error) {
	at, err := k.reads.AtIt(ctx, c.Tenant, finding, c.Scope)
	if err != nil || at.Check.IsZero() {
		return at, err
	}
	switch _, err := readable(ctx, k.store, c, at.Check); {
	case errors.Is(err, shared.ErrNotFound):
		at.Check = shared.ID{}
	case err != nil:
		return aicheckdom.At{}, err
	}
	return at, nil
}

// AskedNow names findings of the caller that are at the model for this check.
func (k *Checks) AskedNow(ctx context.Context, c Caller, check shared.ID) ([]aicheckdom.Asked, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return nil, err
	}
	return k.reads.AskedNow(ctx, c.Tenant, check, c.Scope)
}

// Names says who a check belongs to and its place in line.
func (k *Checks) Names(ctx context.Context, c Caller, check shared.ID) (aicheckdom.Names, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return aicheckdom.Names{}, err
	}
	return k.reads.NamesOf(ctx, c.Tenant, check)
}

// LeftByKind counts what is still to be asked after the trial.
func (k *Checks) LeftByKind(ctx context.Context, c Caller, check shared.ID) (map[string]int, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return nil, err
	}
	return k.reads.LeftByKind(ctx, c.Tenant, check, c.Scope)
}

// Export gives the answers the caller may open.
func (k *Checks) Export(ctx context.Context, c Caller, check shared.ID, emit func(aicheckdom.Exported) error) (int, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return 0, err
	}
	return k.reads.Export(ctx, c.Tenant, check, c.Person, c.Scope, emit)
}

// LookedAt says what people made of the likely false positives so far.
func (k *Checks) LookedAt(ctx context.Context, c Caller, check shared.ID) ([]aicheckdom.Looked, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return nil, err
	}
	return k.reads.LookedAt(ctx, c.Tenant, check, c.Scope)
}

// Summary compares the person with the AI, once all of the trial is judged.
func (k *Checks) Summary(ctx context.Context, c Caller, check shared.ID) (aicheckdom.Summary, error) {
	s, err := readable(ctx, k.store, c, check)
	if err != nil {
		return aicheckdom.Summary{}, err
	}
	switch s.State {
	case aicheckdom.StateReview, aicheckdom.StateRunning, aicheckdom.StateDone, aicheckdom.StateStopped:
	default:
		return aicheckdom.Summary{}, aicheckdom.ErrNotNow
	}
	if s.TrialLeft > 0 {
		return aicheckdom.Summary{}, aicheckdom.ErrTrialOpen
	}
	all, err := k.store.Judged(ctx, c.Tenant, check)
	if err != nil {
		return aicheckdom.Summary{}, err
	}
	return aicheckdom.SumUp(all), nil
}

// Run begins the rest for the kinds the person chose.
func (k *Checks) Run(ctx context.Context, c Caller, check shared.ID, kinds []string) error {
	if _, err := k.mine(ctx, c, check); err != nil {
		return err
	}
	if len(kinds) == 0 {
		return fmt.Errorf("%w: choose at least one kind of finding", shared.ErrValidation)
	}
	sum, err := k.Summary(ctx, c, check)
	if err != nil {
		return err
	}
	may := map[string]bool{}
	for _, a := range sum.Kinds {
		may[a.Kind] = a.Says != aicheckdom.Bad
	}
	for _, kind := range kinds {
		if !may[kind] {
			return ErrKindNotGood
		}
	}
	if _, err := k.store.Run(ctx, c.Tenant, check, kinds); err != nil {
		return err
	}
	k.wake()
	return nil
}

// step applies a rule and says whether it changed anything.
func (k *Checks) step(ctx context.Context, c Caller, check shared.ID, rule func(*aicheckdom.Check) error) (changed bool, err error) {
	_, err = k.store.Change(ctx, c.Tenant, check, func(x *aicheckdom.Check) error {
		was := *x
		if err := rule(x); err != nil {
			return err
		}
		changed = *x != was
		return nil
	})
	if err != nil {
		return false, err
	}
	k.wake()
	return changed, nil
}

// Pause makes the check stand still. Administrators may too.
func (k *Checks) Pause(ctx context.Context, c Caller, check shared.ID) (bool, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return false, err
	}
	return k.step(ctx, c, check, func(x *aicheckdom.Check) error { return x.Hold(aicheckdom.HeldPerson) })
}

// Stop ends the check. Administrators may too.
func (k *Checks) Stop(ctx context.Context, c Caller, check shared.ID) (bool, error) {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return false, err
	}
	return k.step(ctx, c, check, (*aicheckdom.Check).Stop)
}

// Continue goes on where the check stood still.
func (k *Checks) Continue(ctx context.Context, c Caller, check shared.ID) (bool, error) {
	if _, err := k.mine(ctx, c, check); err != nil {
		return false, err
	}
	return k.step(ctx, c, check, (*aicheckdom.Check).Continue)
}

// TakeOver goes on under an administrator's rights when the person has lost
// theirs, or when nobody has opened the check for three days.
func (k *Checks) TakeOver(ctx context.Context, c Caller, check shared.ID) error {
	if _, err := readable(ctx, k.store, c, check); err != nil {
		return err
	}
	if !c.Admin || c.Person.IsZero() {
		return shared.ErrForbidden
	}
	if _, err := k.store.TakeOver(ctx, c.Tenant, check, c.Person); err != nil {
		return err
	}
	k.wake()
	return nil
}
