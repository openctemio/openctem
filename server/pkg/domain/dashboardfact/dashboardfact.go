// Package dashboardfact holds the types of the dashboard fact layer's
// upkeep (server/docs/architecture/dashboards.md, "Facts maintainer"): the
// dirty-queue batches, the per-tenant full runs and the tenant's fact status.
package dashboardfact

import (
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RunKind is why a tenant's facts are being rebuilt in full.
type RunKind string

const (
	// RunInitial builds a tenant's facts for the first time.
	RunInitial RunKind = "initial"
	// RunRequested is a "Rebuild dashboard data" request.
	RunRequested RunKind = "requested"
	// RunNightly is the daily reconciliation.
	RunNightly RunKind = "nightly"
)

// RebuildInterval is the least time between two rebuild requests of one
// tenant, whoever asks (the organization or the console).
const RebuildInterval = time.Hour

// ErrRebuildTooSoon is returned when a rebuild was requested less than
// RebuildInterval ago; RetryAfter says when the next one is accepted.
var ErrRebuildTooSoon = errors.New("dashboard data rebuild was requested less than an hour ago")

// TooSoonError carries when the next rebuild request is accepted.
type TooSoonError struct {
	RetryAt time.Time
}

func (e *TooSoonError) Error() string { return ErrRebuildTooSoon.Error() }

// Unwrap lets errors.Is match ErrRebuildTooSoon.
func (e *TooSoonError) Unwrap() error { return ErrRebuildTooSoon }

// AsTooSoon returns the TooSoonError in err's chain.
func AsTooSoon(err error) (*TooSoonError, bool) {
	var e *TooSoonError
	ok := errors.As(err, &e)
	return e, ok
}

// DirtyBatch is what one claim of a tenant's dirty queue did.
type DirtyBatch struct {
	Claimed    int // queue rows claimed and deleted
	Assets     int // distinct assets among them
	Recomputed int // assets recomputed (findings changed or an age band crossed)
	Changed    int // fact rows written
	// OldestMarkedAt is when the oldest claimed row was marked (zero when
	// nothing was claimed): the fact lag of this batch.
	OldestMarkedAt time.Time
	// More: the claim ended at its time limit, claimed rows are left.
	More bool
}

// DirtyClaim says which queue rows a claim takes. The assets of a tenant are
// divided over Lanes by their id, so claims of different lanes never
// recompute the same asset. The zero value is the only lane.
type DirtyClaim struct {
	Limit int
	Lane  int
	Lanes int
}

// PendingRun is a tenant whose facts need a full run, and why.
type PendingRun struct {
	TenantID shared.ID
	Kind     RunKind
	// InProgress is true when the run already started (resume it).
	InProgress bool
}

// AgedMarkingDue is a tenant whose age bands have to be marked, and the
// start of the interval to mark.
type AgedMarkingDue struct {
	TenantID shared.ID
	Since    time.Time
}

// RunStep is the outcome of one step of a full run.
type RunStep struct {
	Done  bool
	Kind  RunKind
	Drift int // fact rows this step corrected that no change mark explained
}

// Status is a tenant's fact status, for the "Rebuild dashboard data" action.
type Status struct {
	RebuiltAt          *time.Time `json:"rebuilt_at"`
	ReconciledAt       *time.Time `json:"reconciled_at"`
	LastDrift          *int       `json:"last_drift"`
	RebuildRequestedAt *time.Time `json:"rebuild_requested_at"`
	// Running is the kind of the run in progress ("" when none).
	Running RunKind `json:"running,omitempty"`
	// Pending is true when a requested rebuild has not started yet.
	Pending bool `json:"pending"`
	// QueueDepth is the tenant's unprocessed change marks.
	QueueDepth int `json:"queue_depth"`
	// ParkedAssets is the tenant's assets whose changes could not be
	// processed within the queue bound; they are retried on their own.
	ParkedAssets int `json:"parked_assets"`
	// NextRebuildAt is when a new rebuild request is accepted (nil = now).
	NextRebuildAt *time.Time `json:"next_rebuild_at"`
}

// Reasons a batch stopped at its bound (and an asset was parked).
const (
	BoundStatementTimeout = "statement_timeout"
	BoundLockTimeout      = "lock_timeout"
)

// ErrBatchBound is matched (errors.Is) by a BoundError.
var ErrBatchBound = errors.New("dashboard change batch stopped at its bound")

// BoundError is a claim of the change queue stopped by its statement or lock
// timeout: the batch was rolled back and nothing was lost. Reason is
// BoundStatementTimeout or BoundLockTimeout.
type BoundError struct {
	Reason string
	Err    error
}

func (e *BoundError) Error() string { return ErrBatchBound.Error() + " (" + e.Reason + ")" }

// Is lets errors.Is match ErrBatchBound.
func (e *BoundError) Is(target error) bool { return target == ErrBatchBound }

// Unwrap returns the database error.
func (e *BoundError) Unwrap() error { return e.Err }

// AsBound returns the BoundError in err's chain.
func AsBound(err error) (*BoundError, bool) {
	var e *BoundError
	ok := errors.As(err, &e)
	return e, ok
}

// ParkedAsset is an asset whose change marks wait outside the queue until
// RetryAfter, because processing them did not finish within the bound.
type ParkedAsset struct {
	TenantID   shared.ID
	AssetID    shared.ID
	Attempts   int
	RetryAfter time.Time
}

// QueueStats is the platform-wide state of the change queue.
type QueueStats struct {
	// Depth and Oldest cover the marks the queue can claim (parked assets
	// excluded); Oldest is zero when there is none.
	Depth  int
	Oldest time.Time
	// Parked is the number of parked assets; ParkedOldest is when the
	// longest parked one was parked (zero when none).
	Parked       int
	ParkedOldest time.Time
}
