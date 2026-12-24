package aicheck

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What a person decides about a group.
type Choice string

const (
	ChoiceReal          Choice = "real"
	ChoiceFalsePositive Choice = "false_positive"
)

// MostDecided is how many findings one decision takes.
const MostDecided = 500

var (
	// ErrSetChanged: the findings are no longer those the person was shown.
	ErrSetChanged = fmt.Errorf("%w: the findings have changed since the preview", shared.ErrConflict)
	// ErrAdviseOnly: the check only advises; nobody decides from it.
	ErrAdviseOnly = fmt.Errorf("%w: this check only gives advice", shared.ErrConflict)
	// ErrNotFromThis: this answer is no ground for that decision.
	ErrNotFromThis = fmt.Errorf("%w: this group cannot be decided this way", shared.ErrValidation)
)

// Group is the findings of one check of a tool with one answer and, for web
// findings, one weak parameter; for Cannot tell also one reason why.
type Group struct {
	Key                    string
	Tool, Check, Parameter string
	Verdict                Verdict
	Why                    Why
	// Findings the reader may open, Waiting those nobody has decided, Answers how
	// many questions answered them.
	Findings, Waiting, Answers int
	Severities                 map[string]int
	Exploited                  int
	// Others is how many findings of the same check of the tool got another answer.
	Others map[Verdict]int
	// SeenBy is the person other than the reader who opened a finding of it last.
	SeenBy *Seen
	// DecidedBy made the last decision.
	DecidedBy *Seen
}

// Seen is a person and a time.
type Seen struct {
	Person shared.ID
	Name   string
	At     time.Time
}

// GroupFinding is one finding of a group.
type GroupFinding struct {
	Finding              shared.ID
	Title, Location      string
	Reason, Quote, Input string
	Severity             string
	Exploited            bool
	// Waiting: open, and nobody has decided it here. Opened: by the reader.
	Waiting, Opened bool
}

// Single is a finding that is decided by itself, with its group.
type Single struct {
	GroupFinding
	Group   string
	Verdict Verdict
}

// Dangerous findings are dismissed one by one.
func (g GroupFinding) Dangerous() bool { return AskTwice(g.Severity, g.Exploited) }

// MoreDangerous orders findings for a reader: known exploited, then severity.
func MoreDangerous(a, b GroupFinding) int {
	x, y := Candidate{Severity: a.Severity, Exploited: a.Exploited}, Candidate{Severity: b.Severity, Exploited: b.Exploited}
	switch {
	case Before(x, y):
		return -1
	case Before(y, x):
		return 1
	}
	return 0
}

// Opened is the answer of a finding.
type Opened struct {
	Kept
	Model string
	At    time.Time
	// Together is how many findings got this answer.
	Together int
	// Input is what the finding was when it got the answer. Changed: it is not
	// that any more, so the answer no longer holds.
	Input   string
	Changed bool
}

// Decision is a person's decision about findings of a group.
type Decision struct {
	ID, Check, Person shared.ID
	Group             Group
	Reason            string
	Choice            Choice
	// Token is what the person confirmed.
	Token    string
	Findings []shared.ID
	// Moved are those of an unfinished "real" that have that status by now: a
	// finding is new when it is claimed.
	Moved []shared.ID
	// Finished: it was carried out. A decision that was cut off is repeated.
	Finished bool
	Bulk     shared.ID
	Counts   map[string]int
}

// Groups reads the results of a check and keeps what people decide. Every read
// is for one reader: findings they may not open are in no number.
type Groups interface {
	Groups(ctx context.Context, tenant, check, reader shared.ID, scope *shared.DataScope, v Verdict, why Why, limit, offset int) ([]Group, error)
	// Group reads one with all its findings.
	Group(ctx context.Context, tenant, check, reader shared.ID, scope *shared.DataScope, key string) (*Group, []GroupFinding, error)
	// OneByOne lists the waiting likely false positives of all groups that are too
	// dangerous to dismiss together, and counts them. Limit 0: the number alone.
	OneByOne(ctx context.Context, tenant, check, reader shared.ID, scope *shared.DataScope, limit, offset int) ([]Single, int, error)
	// Open gives the answer of a finding, and notes that the person has seen it. A
	// finding of the trial has none until it is judged.
	Open(ctx context.Context, tenant, check, finding, person shared.ID, scope *shared.DataScope) (*Opened, error)
	// Decision reads one; shared.ErrNotFound: there is none.
	Decision(ctx context.Context, tenant, id shared.ID) (*Decision, error)
	// Claim keeps the findings for this decision, all or none (ErrSetChanged).
	Claim(ctx context.Context, tenant shared.ID, d Decision) error
	// Drop takes back a decision that was not carried out.
	Drop(ctx context.Context, tenant, id shared.ID) error
	// FinishDecision stores what came of it and gives back what was not done.
	FinishDecision(ctx context.Context, tenant shared.ID, d Decision, notDone []shared.ID) error
	// GroupsWaiting counts the groups that wait for a person.
	GroupsWaiting(ctx context.Context, tenant, check shared.ID) (int, error)
}
