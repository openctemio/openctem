package aitriage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What becomes of the questions people ask the AI
// (docs/specs/ai-question-results.md).

// AnswerState is what stands between a finding and its last AI answer. There is
// one map of it, read by the finding, the list and the notice.
type AnswerState string

// The states. The first three have no answer yet, StateNoAnswer never had one.
const (
	StateWaiting  AnswerState = "waiting"
	StateOnHold   AnswerState = "on_hold"
	StateWorking  AnswerState = "working"
	StateNoAnswer AnswerState = "no_answer"
	// StateDiffersScanner: the answer differs from what the scanner reported.
	StateDiffersScanner AnswerState = "differs_scanner"
	// StateDiffersPerson: it differs from what a person decided.
	StateDiffersPerson AnswerState = "differs_person"
	// StateWaitsApproval: a request for the finding was filed after the answer.
	StateWaitsApproval AnswerState = "waits_approval"
	StateLooked        AnswerState = "looked"
	StateAgrees        AnswerState = "agrees"
	StateClosed        AnswerState = "closed"
	StateCannotTell    AnswerState = "cannot_tell"
	// StateOlder: a result from before answers had a verdict.
	StateOlder AnswerState = "older"
)

// Groups of the list.
const (
	GroupNeedsLook = "needs_look"
	GroupWorking   = "working"
	GroupFinished  = "finished"
)

// QuestionGroups are the values the list filters by.
func QuestionGroups() []string { return []string{GroupNeedsLook, GroupWorking, GroupFinished} }

// ValidQuestionGroup accepts a group, or none for all.
func ValidQuestionGroup(group string) bool {
	return group == "" || slices.Contains(QuestionGroups(), group)
}

const (
	// QuestionDays is how far back the list of one's own questions goes.
	QuestionDays = 30
	// MaxRepeatsADay is how often a finding is asked about again, in one day
	// (UTC), while nothing that is sent has changed.
	MaxRepeatsADay = 3
)

// Look says who looked at an answer and left the finding as it is.
type Look struct {
	// Person is zero, and Name empty, once the account is gone.
	Person shared.ID
	Name   string
	At     time.Time
}

// QuestionFilter says which of a person's questions are read. The numbers are of
// what the search finds, in every group.
type QuestionFilter struct {
	Since time.Time
	// Group is one of the groups; "" is all of them.
	Group string
	// Search is a part of the finding's title or place; "" finds all.
	Search        string
	Limit, Offset int
}

// Giver is the person a run is done for: who asked first. They are responsible for
// it; the others who asked get the answer too. Person is zero when the account is
// gone.
type Giver struct {
	Person shared.ID
	Name   string
}

// AskingRule is the automation that asked for a run; zero when none did, or when it
// is gone.
type AskingRule struct {
	ID   shared.ID
	Name string
}

// Answer is where a finding stands with the AI.
type Answer struct {
	State AnswerState
	// NeedsLook: the answer differs, and nobody has looked or decided since.
	NeedsLook bool
	// Run is the answer, or without one the last try.
	Run  shared.ID
	Look *Look
	// GivenBy is nil for a run nobody asked for.
	GivenBy *Giver
	// Hidden: the finding's asset is not the organization's any more, so no list
	// shows the finding and nobody is told about it.
	Hidden bool
}

// Question is one finding a person asked the AI about.
type Question struct {
	Answer
	Finding         shared.ID
	Title, Location string
	// Severity is the finding's, Suggested the answer's.
	Severity, Suggested string
	// Written is the answer as stored with the run; "" while a run is open.
	Written string
	AskedAt time.Time
	EndedAt *time.Time
	// Failure is the code of the last try, when that one failed.
	Failure string
}

// QuestionCounts are the numbers of the groups.
type QuestionCounts struct{ NeedsLook, Working, Finished int }

// Of is the number of a group, or of all.
func (c QuestionCounts) Of(group string) int {
	switch group {
	case GroupNeedsLook:
		return c.NeedsLook
	case GroupWorking:
		return c.Working
	case GroupFinished:
		return c.Finished
	}
	return c.NeedsLook + c.Working + c.Finished
}

var (
	// ErrAnswerReplaced: there is a newer answer than the one looked at.
	ErrAnswerReplaced = errors.New("a newer answer is there")
	// ErrPersonNeeded: only a signed-in person looks at an answer.
	ErrPersonNeeded = errors.New("a signed-in person is needed")
)

// RepeatLimitError: the finding was asked about again as often as a day allows.
type RepeatLimitError struct {
	Limit int
	// Until is when it can be asked again.
	Until time.Time
}

func (e *RepeatLimitError) Error() string {
	return fmt.Sprintf("the AI was asked again %d times today and nothing has changed", e.Limit)
}

// Answers is the store of what becomes of the questions. The runs of AI checks
// are no part of it, whatever is asked for.
type Answers interface {
	// Questions lists what the person asked, one entry a finding,
	// only findings inside the scope and open to the viewer on ctx.
	Questions(ctx context.Context, tenant, person shared.ID, scope *shared.DataScope, of QuestionFilter) ([]Question, QuestionCounts, error)
	// AnswerOf is where a finding stands. shared.ErrNotFound: nobody asked.
	AnswerOf(ctx context.Context, tenant, finding shared.ID) (*Answer, error)
	// KeepLook records the first look at an answer and returns the one that
	// counts. shared.ErrNotFound: no such answer of the finding;
	// ErrAnswerReplaced: there is a newer one.
	KeepLook(ctx context.Context, tenant, finding, run, person shared.ID) (look *Look, first bool, err error)
	// KeepSent stores who the claimed run is done for and what it is asked with,
	// before the question is sent. shared.ErrNotFound: the run is not the caller's.
	KeepSent(ctx context.Context, tenant, run shared.ID, with Settings) error
	// Givers finds who runs were done for. A run nobody asked for is left out.
	Givers(ctx context.Context, tenant shared.ID, runs []shared.ID) (map[shared.ID]Giver, error)
	// Automatic finds the runs that were started without a person, each with the
	// automation that asked. Every other run is left out.
	Automatic(ctx context.Context, tenant shared.ID, runs []shared.ID) (map[shared.ID]AskingRule, error)
	// PaidRepeats counts the runs since `since` that asked again what `run` had
	// answered, and that reached the model.
	PaidRepeats(ctx context.Context, tenant, finding, run shared.ID, since time.Time) (int, error)
	// Askers lists the people who pressed for a run themselves, the first one first.
	Askers(ctx context.Context, tenant, run shared.ID) ([]shared.ID, error)
}
