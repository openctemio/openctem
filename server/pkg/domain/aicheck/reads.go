package aicheck

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Listed is a check in a list.
type Listed struct {
	ID        shared.ID
	State     State
	Held      Held
	StartedBy shared.ID
	// Name is empty when the person is gone.
	Name    string
	Created time.Time
	Ended   *time.Time
}

// TrialItem is a finding of the trial. Judged and Answer are empty until the
// person has judged it.
type TrialItem struct {
	Finding               shared.ID
	Title, Severity, Kind string
	Location              string
	Exploited             bool
	// Answered: the AI has given its answer; what it is comes with the judgement.
	Answered       bool
	Judged, Answer Verdict
}

// Names is who a check belongs to, and its place in line.
type Names struct {
	StartedBy, Runner string
	// Position is 1 for the next one; 0 when it is not in line.
	Position int
}

// Looked says of one kind how many findings the AI called a likely false
// positive, how many of them people have looked at, and how many of those are
// real for them.
type Looked struct {
	Kind                                 string
	FalsePositives, LookedAt, Overturned int
	// Confirmed are false positives by a person's decision.
	Confirmed int
}

// Exported is one finding with its answer. SECURITY: no quote; an export never
// carries evidence.
type Exported struct {
	Finding                                             shared.ID
	Title, Location, Severity, Status, Kind, Tool, Name string
	Parameter, Reasons, Model                           string
	Verdict                                             Verdict
	Why                                                 Why
	Choice                                              Choice
	At                                                  *time.Time
	// HeldBack: it has an answer, which is not told before the trial is judged.
	HeldBack bool
}

// Estimate is about what the questions that are left will take.
type Estimate struct {
	Questions int
	Tokens    int64
	// Measured: it comes from what the questions so far took.
	Measured bool
}

// KindWithoutGround counts the findings of a kind that are still to be asked and
// cannot end as a likely false positive, for one reason.
type KindWithoutGround struct {
	Kind string
	Why  NoGround
	// Findings of the Of that are still to be asked.
	Findings, Of int
}

// Month is what an organization can still use of its monthly tokens, up to where
// the budget refuses the next question. A platform administrator sets it.
type Month struct {
	Left     int64
	RenewsAt time.Time
	// Own: it is the organization's own stop for its own key.
	Own bool
}

// Settings is what a person can change of a check. Nil: as it is.
type Settings struct {
	Prepare     *bool
	LimitTokens *int64
	Hours       *Hours
	// WithoutProof: as in New. Only before the check has begun.
	WithoutProof *bool
}

// Unanswered is a finding without an answer, for a person to look at.
type Unanswered struct {
	Finding                         shared.ID
	Title, Severity, Kind, Location string
	Exploited                       bool
	// Failed: it was asked and no answer came; else it was left out.
	Failed bool
	// Reason is the code of its last run, or why it was left out.
	Reason string
}

// AtState is where the work of a check on one finding stands.
type AtState string

const (
	AtWaiting AtState = "waiting"
	AtWorking AtState = "working"
	AtOnHold  AtState = "on_hold"
)

// At is one finding inside a check. The zero value: no check is to ask about it.
type At struct {
	State AtState
	// Held is why it is on hold.
	Held Held
	// Since is when it was asked; nil while it is not.
	Since *time.Time
	Check shared.ID
}

// Asked is a finding that is at the model now.
type Asked struct {
	Finding                   shared.ID
	Title, Severity, Location string
	Since                     time.Time
}

// AskedShown is how many of the findings at the model are named.
const AskedShown = 8

// Reads is what people see of checks.
type Reads interface {
	// List names the checks a person started or took over, the newest first; of the
	// whole organization for the zero person.
	List(ctx context.Context, tenant, person shared.ID, limit, offset int) (list []Listed, total int, err error)
	// CountsFor counts the findings the reader may open, and no answer of the trial
	// that nobody has judged.
	CountsFor(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) (Counts, error)
	Trial(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) ([]TrialItem, error)
	LookedAt(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) ([]Looked, error)
	// AtIt says where the checks stand with a finding. shared.ErrNotFound: not one
	// of this scope.
	AtIt(ctx context.Context, tenant, finding shared.ID, scope *shared.DataScope) (At, error)
	// AskedNow names at most AskedShown findings of the scope that are at the
	// model, one for each question, the longest there first.
	AskedNow(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) ([]Asked, error)
	Estimate(ctx context.Context, tenant, check shared.ID) (Estimate, error)
	// WithoutGround is ordered by kind, then by reason. Only findings of the scope.
	WithoutGround(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) ([]KindWithoutGround, error)
	// Speed measures; connection is where the questions go now, empty: not known.
	Speed(ctx context.Context, tenant, check shared.ID, connection string) (Speed, error)
	NamesOf(ctx context.Context, tenant, check shared.ID) (Names, error)
	// LeftByKind counts the findings of each kind that are still to be asked
	// after the trial.
	LeftByKind(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) (map[string]int, error)
	// Export gives the answers a reader may open, one finding after the other. One
	// export runs for a person at a time (vulnerability.ErrExportInProgress).
	Export(ctx context.Context, tenant, check, person shared.ID, scope *shared.DataScope, emit func(Exported) error) (int, error)
	// Unanswered lists findings that failed or were left out, the most dangerous
	// first, for one reason or, empty, for all.
	Unanswered(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope, reason string, limit, offset int) (list []Unanswered, total int, err error)
	// Enlarge adds findings of the kind to the trial, which then runs again.
	Enlarge(ctx context.Context, tenant, check shared.ID, kind string) error
	Set(ctx context.Context, tenant, check shared.ID, s Settings) error
}
