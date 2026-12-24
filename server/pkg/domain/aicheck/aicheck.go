// Package aicheck holds the rules of an AI check of many findings
// (docs/specs/ai-check-findings.md): which answer the server accepts from a
// model, which findings the trial takes, when the rest may run, and when a
// check stands still.
package aicheck

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MaxFindings is the largest check.
const MaxFindings = 20_000

// State is where a check is.
type State string

// States of a check, in their order.
const (
	StatePreparing State = "preparing"
	StateReady     State = "ready"
	// StateLine: started, and another check of the organization runs.
	StateLine    State = "in_line"
	StateTrial   State = "trial"
	StateReview  State = "review"
	StateRunning State = "running"
	StateDone    State = "done"
	StateStopped State = "stopped"
)

// Held is why a check stands still; empty: it does not.
type Held string

// Reasons to stand still.
const (
	HeldPerson Held = "person"
	HeldBudget Held = "budget"
	HeldLimit  Held = "limit"
	// HeldAway: the model does not answer. Nobody has to do anything.
	HeldAway        Held = "model_away"
	HeldAnswersFail Held = "answers_fail"
	// HeldProvider: the connection refuses. A small question tells when it does not
	// any more; a person can also continue.
	HeldProvider   Held = "provider"
	HeldNotAllowed Held = "not_allowed"
	HeldNoAccess   Held = "no_access"
	HeldChanged    Held = "connection_changed"
	// HeldFirst: the first part of the rest is done, and a person looks at it.
	HeldFirst Held = "first_500"
	// HeldNotOpened: nobody who may run it has opened it for three days.
	HeldNotOpened Held = "not_opened"
)

// Check is the part of a check that its rules need.
type Check struct {
	State State
	Held  Held
	// TrialLeft is how many findings of the trial nobody has judged.
	TrialLeft int
	// AskedAfterTrial counts the findings of the rest that were asked.
	AskedAfterTrial int
	// FirstSeen: a person has continued after the first part.
	FirstSeen bool
	// Refusing: the connection refused, and nothing was answered since, also when
	// the check has gone on by itself in between. People know.
	Refusing bool
}

// ErrNotNow: the step does not fit the state of the check.
var ErrNotNow = fmt.Errorf("%w: the check is not at this step", shared.ErrConflict)

// ErrPreparedAnew: what may be sent has changed since the estimate, so the check
// is prepared again before a person starts it.
var ErrPreparedAnew = fmt.Errorf("%w: the AI settings have changed, the estimate is made again", shared.ErrConflict)

// ErrNotAvailable: the organization does not use AI for this, or has no
// connection for it, so a check could never ask.
var ErrNotAvailable = fmt.Errorf("%w: AI triage is not available", shared.ErrConflict)

// ErrNoLimit: a check asks nothing before a person has set its limit.
var ErrNoLimit = fmt.Errorf("%w: set the limit of tokens first", shared.ErrConflict)

// ErrTrialOpen: findings of the trial still wait for a person.
var ErrTrialOpen = fmt.Errorf("%w: judge every finding of the trial first", shared.ErrConflict)
