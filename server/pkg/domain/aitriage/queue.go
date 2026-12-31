package aitriage

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The queue of AI triage runs (docs/specs/ai-work-queue.md). The waiting rows
// are the queue; this file holds its order and its limits.

// Lane is how soon a kind of request is run; a smaller number goes first.
type Lane int16

const (
	// LanePress: a person asked for one finding.
	LanePress Lane = 1
	// LaneChosen: a person chose several findings at once.
	LaneChosen Lane = 2
	// LaneAutomatic: nobody asked, a policy did.
	LaneAutomatic Lane = 3
	// LaneCheck: a question of an AI check of many findings.
	LaneCheck Lane = 4
)

const (
	// MaxWaitingPerson and MaxWaitingOrg bound what waits.
	MaxWaitingPerson = 100
	MaxWaitingOrg    = 1000
	// ClaimLease is how long a claimed run may go without a sign of life before
	// it goes back to the queue, MaxClaims how often it is run in all.
	ClaimLease = 2 * time.Minute
	MaxClaims  = 3
	// MaxClaimTime ends a claimed run whose worker lives and whose model does not
	// answer. It holds four questions of ten minutes and what is around them.
	MaxClaimTime = 45 * time.Minute
	// lowerLaneEvery: every fifth run comes from a lower lane.
	lowerLaneEvery = 5
)

// MaxAutomationAsks is how often a day automations may ask about one finding. A
// person can always ask.
const MaxAutomationAsks = 3

// ErrAutomationLimit: automations have asked often enough about a finding today.
var ErrAutomationLimit = fmt.Errorf("%w: automations have asked the AI about this finding %d times today", shared.ErrConflict, MaxAutomationAsks)

// QueueFullError refuses a request that would pass a limit. Nothing of it was
// queued.
type QueueFullError struct {
	// Person: the limit of the person, not of the organization.
	Person         bool
	Waiting, Limit int
}

func (e *QueueFullError) Error() string {
	return fmt.Sprintf("the AI queue is full: %d of %d waiting", e.Waiting, e.Limit)
}

// Is makes it a conflict for callers that know no more.
func (e *QueueFullError) Is(target error) bool { return target == shared.ErrConflict }

// Waiting is what waits of one person, or of an organization's automatic
// triage (zero Person), in one lane.
type Waiting struct {
	Lane   Lane
	Tenant shared.ID
	Person shared.ID
	Count  int
	Oldest time.Time
}

type personOf struct{ tenant, person shared.ID }

// Turns remembers when each organization and each person of a connection was
// last served, as the number of the run they got.
type Turns struct {
	Started int64
	orgs    map[shared.ID]int64
	people  map[personOf]int64
}

// NewTurns starts from the number of runs started on the connection.
func NewTurns(started int64) *Turns {
	return &Turns{Started: started, orgs: map[shared.ID]int64{}, people: map[personOf]int64{}}
}

// ServedOrg and ServedPerson restore what was stored.
func (t *Turns) ServedOrg(tenant shared.ID, at int64) { t.orgs[tenant] = at }

// ServedPerson: see ServedOrg.
func (t *Turns) ServedPerson(tenant, person shared.ID, at int64) {
	t.people[personOf{tenant, person}] = at
}

// Next picks whose run comes next and takes it off w; -1 when nothing waits.
// The first lane goes first, except that every fifth run comes from the lower
// lane whose oldest run waited longest; from the lane of the checks only when no
// person waits. In a lane the organization that was
// served longest ago is next, and in it the person.
func (t *Turns) Next(w []Waiting) int {
	lane := Lane(0)
	for _, g := range w {
		if g.Count > 0 && (lane == 0 || g.Lane < lane) {
			lane = g.Lane
		}
	}
	if lane == 0 {
		return -1
	}
	t.Started++
	if t.Started%lowerLaneEvery == 0 {
		var oldest time.Time
		top := lane
		for _, g := range w {
			if g.Lane == LaneCheck && top < LaneAutomatic {
				continue
			}
			if g.Count > 0 && g.Lane > top && (oldest.IsZero() || g.Oldest.Before(oldest)) {
				lane, oldest = g.Lane, g.Oldest
			}
		}
	}
	best, first := -1, Waiting{}
	for i, g := range w {
		if g.Count > 0 && g.Lane == lane && (best < 0 || t.before(g, first)) {
			best, first = i, g
		}
	}
	if best < 0 {
		return -1
	}
	w[best].Count--
	t.orgs[w[best].Tenant] = t.Started
	t.people[personOf{w[best].Tenant, w[best].Person}] = t.Started
	return best
}

func (t *Turns) before(a, b Waiting) bool {
	if x, y := t.orgs[a.Tenant], t.orgs[b.Tenant]; x != y {
		return x < y
	}
	if a.Tenant == b.Tenant {
		if x, y := t.people[personOf{a.Tenant, a.Person}], t.people[personOf{b.Tenant, b.Person}]; x != y {
			return x < y
		}
	}
	if !a.Oldest.Equal(b.Oldest) {
		return a.Oldest.Before(b.Oldest)
	}
	return a.Tenant.String()+a.Person.String() < b.Tenant.String()+b.Person.String()
}

// Ahead is how many runs start before the one that has `earlier` runs of its
// own group in front of it. It stops counting at most.
func (t *Turns) Ahead(w []Waiting, group, earlier, most int) int {
	for n := range most {
		i := t.Next(w)
		if i < 0 {
			return n
		}
		if i == group {
			if earlier == 0 {
				return n
			}
			earlier--
		}
	}
	return most
}

// Place is where a waiting run stands.
type Place struct {
	// Ahead is how many runs of the same organization start before it. It is all
	// a person is told as a number.
	Ahead int
	// Others is roughly what else does, too high rather than too low: the runs of
	// other organizations, and their own where Ahead stopped counting. It only
	// goes into the rough time (AboutShown) and is never shown.
	Others int
}

// aboutSteps are the times shown on a connection organizations share; the last
// one means "or longer".
var aboutSteps = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 30 * time.Minute, time.Hour}

// AboutShown is the rough time a person sees. On a connection several
// organizations share it comes in steps, so that it does not count what others
// have waiting.
func AboutShown(d time.Duration, shared bool) time.Duration {
	if !shared || d <= 0 {
		return d
	}
	for _, step := range aboutSteps {
		if d <= step {
			return step
		}
	}
	return aboutSteps[len(aboutSteps)-1]
}

// QueueRequest is one finding a person asked for.
type QueueRequest struct {
	Finding    shared.ID
	Lane       Lane
	Connection string
}

// QueuedRun is the run that will answer a request.
type QueuedRun struct {
	Finding shared.ID
	Run     shared.ID
	// Joined: the run was there already.
	Joined bool
	// InWork: a large work has the finding; nothing was queued and there is no
	// run.
	InWork bool
	// AIAgentOnIt: an AI agent somebody connected checks the finding, so nothing
	// was queued. Run is empty.
	AIAgentOnIt bool
}

// ClaimedRun is a run a worker holds. Claim numbers it: what an earlier holder
// still writes is refused.
type ClaimedRun struct {
	Run, Tenant, Finding shared.ID
	Claim                int
	// Failed is how often it was tried in vain.
	Failed int
	// Automatic: a policy asked for it, so it runs without a person too.
	Automatic bool
	// Responsible is the person an automation's run counts by. Zero: a person
	// asked, or automatic triage did, which counts by whoever turned it on.
	Responsible shared.ID
	// Cause is the automation step that asked, as the automations wrote it. Its
	// event carries it, so that no automation starts itself. Empty: none did.
	Cause string
	// Check: it is a question of an AI check. Its answer changes nothing by itself.
	Check bool
}

type claimKey struct{}

// WithClaim marks the work of a claimed run: what it writes counts only while
// the claim is held.
func WithClaim(ctx context.Context, c ClaimedRun) context.Context {
	return context.WithValue(ctx, claimKey{}, c)
}

// ClaimOf reports what WithClaim recorded.
func ClaimOf(ctx context.Context) (ClaimedRun, bool) {
	c, ok := ctx.Value(claimKey{}).(ClaimedRun)
	return c, ok
}

// QueuedConnection is a connection with work, and the organizations that have
// some.
type QueuedConnection struct {
	Connection string
	Tenants    []shared.ID
}

// Wait reasons people see.
const (
	WaitProviderAway = "provider_away"
	WaitBudget       = "budget_exhausted"
	// WaitOwnLimit: the organization's own monthly stop for its own key.
	WaitOwnLimit = "own_limit_reached"
	WaitPaused   = "paused"
	// WaitNoAIAccess: nobody who waits for it can use AI.
	WaitNoAIAccess = "no_ai_access"
)

// Queue is the store of the waiting runs.
type Queue interface {
	// Ask queues every finding for the person or none of them: a QueueFullError
	// says which limit was passed. A finding that waits or runs already is
	// joined.
	Ask(ctx context.Context, tenant, person shared.ID, requests []QueueRequest) ([]QueuedRun, error)
	// AskAutomatic queues a finding for automatic triage, or finds the run it has.
	// Without room it is marked, to be queued later (zero run). responsible is the
	// person behind an automation, zero for automatic triage; cause is the step of
	// it (ClaimedRun.Cause). ErrAutomationLimit: automations have asked about the
	// finding MaxAutomationAsks times today.
	AskAutomatic(ctx context.Context, tenant, finding shared.ID, connection string, delay time.Duration, responsible shared.ID, cause string) (run shared.ID, err error)
	// Marked lists marked findings of organizations with room, at most as many as
	// each has room for: highest severity first, then oldest.
	Marked(ctx context.Context, limit int) ([]MarkedFinding, error)
	// Unmark ends a mark: automatic triage no longer covers the finding.
	Unmark(ctx context.Context, tenant, finding shared.ID) error
	// Claim takes up to n runs of a connection in the order of the queue.
	Claim(ctx context.Context, connection string, n int) ([]ClaimedRun, error)
	// Renew is the sign of life of a claimed run; false: somebody else has it.
	Renew(ctx context.Context, c ClaimedRun) (bool, error)
	// PutBack returns a claimed run to the queue. failed counts a try in vain.
	PutBack(ctx context.Context, c ClaimedRun, after time.Duration, reason string, failed bool) error
	// WakeHeld lets the organization's runs that wait for this reason start now.
	WakeHeld(ctx context.Context, tenant shared.ID, reason string) error
	// Connections lists the connections with a run that may start now.
	Connections(ctx context.Context) ([]QueuedConnection, error)
	// Unassigned lists waiting runs from before the queue, Assign gives them
	// their connection, lane and person.
	Unassigned(ctx context.Context, limit int) ([]ClaimedRun, error)
	Assign(ctx context.Context, tenant, run shared.ID, connection string) error
	// People lists who waits for a run, Keep takes everybody else off it.
	People(ctx context.Context, c ClaimedRun) ([]shared.ID, error)
	Keep(ctx context.Context, c ClaimedRun, people []shared.ID) error
	// ReturnDead puts runs whose worker died back, and ends those that were run
	// MaxClaims times. It returns both.
	ReturnDead(ctx context.Context) (ended, back []ClaimedRun, err error)
	// Withdraw takes the person's request back while the run waits. Without
	// anybody left the run ends. shared.ErrNotFound: they have no request;
	// ErrRunStarted: too late.
	Withdraw(ctx context.Context, tenant, person, finding shared.ID) error
	// WithdrawAll takes everything back the person waits for and that has not
	// started, and counts it.
	WithdrawAll(ctx context.Context, tenant, person shared.ID) (int, error)
	// Cancel ends the finding's waiting run for everybody. Errors as Withdraw.
	Cancel(ctx context.Context, tenant, finding shared.ID) error
	// Place is where the finding's waiting run stands; Ahead stops at `most`.
	// shared.ErrNotFound: none waits.
	Place(ctx context.Context, tenant, finding shared.ID, most int) (Place, error)
	// State is what the person sees of the finding's waiting or running run.
	// shared.ErrNotFound: there is none.
	State(ctx context.Context, tenant, person, finding shared.ID) (*RunState, error)
	// SetPaused stops or continues a scope (PauseOrg, or a connection). It
	// reports whether anything changed.
	SetPaused(ctx context.Context, scope string, tenant, person shared.ID, on bool) (changed bool, err error)
	// PausedSince reports the first of the scopes that is paused.
	PausedSince(ctx context.Context, scopes ...string) (at *time.Time, err error)
	// Figures counts the runs of a connection for each lane, of one
	// organization or (zero tenant) of all.
	Figures(ctx context.Context, connection string, tenant shared.ID) (*QueueFigures, error)
}

// MarkedFinding is a finding automatic triage covers that found no room.
type MarkedFinding struct {
	Tenant, Finding, Responsible shared.ID
	// Cause: see ClaimedRun.
	Cause string
}

// RunState is a run that waits or runs.
type RunState struct {
	Run        shared.ID
	Connection string
	Running    bool
	// Mine: the person waits for it.
	Mine bool
	// Reason is why it stands still, if it does.
	Reason string
	// Typical is how long an answer of the connection takes; 0 while fewer than
	// KnownAnswers are known.
	Typical time.Duration
}

// KnownAnswers is from how many answers on a rough time is shown.
const KnownAnswers = 5

// String names the lane.
func (l Lane) String() string {
	switch l {
	case LanePress:
		return "one"
	case LaneChosen:
		return "chosen"
	case LaneCheck:
		return "check"
	default:
		return "automatic"
	}
}

// LaneFigures counts one lane.
type LaneFigures struct {
	Lane    Lane `json:"lane"`
	Waiting int  `json:"waiting"`
	Running int  `json:"running"`
	// Oldest is when the run that waits longest was requested.
	Oldest *time.Time `json:"oldest,omitempty"`
}

// QueueFigures is what an administrator sees of a connection.
type QueueFigures struct {
	Lanes []LaneFigures
	// Marked is how many findings wait for room in the queue.
	Marked int
}

// PauseOrg is the scope of all AI work of an organization.
func PauseOrg(tenant shared.ID) string { return "org:" + tenant.String() }

// ErrRunStarted: a run that started is not taken back.
var ErrRunStarted = fmt.Errorf("%w: the analysis has started", shared.ErrConflict)
