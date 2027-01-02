// Package accessreview is the periodic review of who has access to an
// organization: one row per person, machine account and orphan API key, with
// what it can do, what it sees and why somebody should look at it.
//
// A review never changes access. Keeping a row records that a person looked;
// changing or removing someone happens in the dialogs that own that right, and
// the review records that it happened. A row nobody answers keeps its access.
package accessreview

import (
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Errors of the review.
var (
	ErrNotFound    = fmt.Errorf("%w: access review not found", shared.ErrNotFound)
	ErrAlreadyOpen = fmt.Errorf("%w: a review is already open", shared.ErrConflict)
	ErrNoneOpen    = fmt.Errorf("%w: no review is open", shared.ErrConflict)
	ErrNotFinished = fmt.Errorf("%w: the review is not finished", shared.ErrConflict)
	ErrSelfReview  = fmt.Errorf("%w: you cannot review your own access", shared.ErrForbidden)
	ErrDecisions   = fmt.Errorf("%w: send 1 to %d decisions, each \"keep\"", shared.ErrValidation, MaxDecisions)
)

// MaxDecisions is the most rows one request decides.
const MaxDecisions = 100

// NotSeenAfter is how long without a sign-in (or a key use) makes a row one
// to look at.
const NotSeenAfter = 90 * 24 * time.Hour

// Kind of a row.
type Kind string

const (
	KindPerson  Kind = "person"
	KindMachine Kind = "machine"
	// KindKey is an active API key with no account behind it.
	KindKey Kind = "key"
)

// Status of a review.
type Status string

const (
	StatusOpen     Status = "open"
	StatusFinished Status = "finished"
)

// Decision on a row.
type Decision string

const (
	DecisionPending    Decision = "pending"
	DecisionKeep       Decision = "keep"
	DecisionChanged    Decision = "changed"
	DecisionRemoved    Decision = "removed"
	DecisionNotChecked Decision = "not_checked"
)

// Outcome of one decision in a request.
type Outcome string

const (
	OutcomeKept             Outcome = "kept"
	OutcomeChanged          Outcome = "changed"
	OutcomeNeedsSingleCheck Outcome = "needs_single_check"
	OutcomeNotFound         Outcome = "not_found"
)

// Review is one pass over the organization's access.
type Review struct {
	ID         shared.ID
	TenantID   shared.ID
	Status     Status
	StartedBy  *shared.ID
	StartedAt  time.Time
	FinishedBy *shared.ID
	FinishedAt *time.Time
	ResultHash string
}

// Sees is how much of the organization's data a row reaches: everything, or a
// number of assets (and, with none, the findings assigned to the person).
// Names of assets, programs and campaigns are never part of it.
type Sees struct {
	Everything bool     `json:"everything"`
	Assets     int      `json:"assets"`
	Teams      []string `json:"teams,omitempty"`
	Findings   int      `json:"assigned_findings,omitempty"`
}

// Item is a row of a review.
type Item struct {
	ReviewID      shared.ID
	SubjectID     shared.ID // the account, or the key
	MemberID      shared.ID // the membership, or the key
	Kind          Kind
	UserID        *shared.ID
	APIKeyID      *shared.ID
	Name          string
	Email         string
	ToCheck       bool
	Flags         []Flag
	Version       string
	Snapshot      Snapshot
	Can           []string
	Sees          *Sees
	Decision      Decision
	DecidedBy     *shared.ID
	DecidedByName string // read only
	DecidedAt     *time.Time
}

// Subject is who a row is about, with their access as it is now.
type Subject struct {
	SubjectID shared.ID
	MemberID  shared.ID
	UserID    *shared.ID
	APIKeyID  *shared.ID
	Name      string
	Email     string
	Access    Snapshot
}

// Counts of a review's rows.
type Counts struct {
	ToCheck          int
	Unchanged        int
	ToCheckPending   int
	UnchangedPending int
}
