package scan

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ScheduleClaim is one due occurrence a scheduler replica holds. It is a
// lease: whoever holds it settles the occurrence before Until, or another
// replica takes it again.
type ScheduleClaim struct {
	ScanID   shared.ID
	TenantID shared.ID
	// Occurrence is the scan's next_run_at when it was claimed. It stays
	// there until the occurrence is settled.
	Occurrence time.Time
	Until      time.Time
	// Attempt counts the claims of this occurrence, this one included; a
	// replica that died while it held the claim counts.
	Attempt int
	// HasRun: a run of this occurrence exists already (its replica died
	// before it moved the schedule on). It must not be started again.
	HasRun bool
	// ActiveSince is when the scan's organization last became active again
	// (nil: never suspended).
	ActiveSince *time.Time
}

// ScheduleClaimRequest asks for due occurrences.
type ScheduleClaimRequest struct {
	// Now bounds what is due: next_run_at <= Now.
	Now time.Time
	// After is where the turn of the organizations stands: they are served
	// in id order, starting behind this one, and around again (zero: from the start).
	After shared.ID
	// Limit is the most occurrences to claim, one per organization.
	Limit int
	// Lease is how long the claims hold.
	Lease time.Duration
}

// ScheduleStore is what the scan scheduler needs from storage
// (postgres.ScanRepository).
//
// ClaimDueScans is the one method that reads across organizations. Every
// other one works on one claim and is scoped to the claim's organization.
// SkipOccurrence, MissOccurrence, RetryOccurrence and ReleaseOccurrence are
// compare-and-set on the claim: they report false, and change nothing, when the scan was edited or paused
// meanwhile or the claim passed to another replica.
type ScheduleStore interface {
	// WatchSchedule records that a scheduler is running now and returns
	// since when one has been, on any replica, without a gap longer than gap.
	WatchSchedule(ctx context.Context, holder string, gap time.Duration) (time.Time, error)
	// ClaimDueScans claims due occurrences of active organizations.
	ClaimDueScans(ctx context.Context, req ScheduleClaimRequest) ([]ScheduleClaim, error)
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*Scan, error)

	// AdvanceServed moves the schedule to next if the occurrence has a run
	// (started, failed or blocked), and reports whether it has one. It asks
	// for the run, not for a live claim.
	AdvanceServed(ctx context.Context, c ScheduleClaim, next *time.Time) (bool, error)
	// SkipOccurrence moves the schedule to next without a run (an overlap,
	// or a deferral to a scan window).
	SkipOccurrence(ctx context.Context, c ScheduleClaim, next *time.Time) (bool, error)
	// MissOccurrence is SkipOccurrence that also keeps the missed time and
	// its reason code on the scan, in the same write.
	MissOccurrence(ctx context.Context, c ScheduleClaim, next *time.Time, reason string) (bool, error)
	// RetryOccurrence keeps the occurrence due and lets it be claimed again
	// after delay.
	RetryOccurrence(ctx context.Context, c ScheduleClaim, delay time.Duration) (bool, error)
	// ReleaseOccurrence gives an occurrence that was not tried back at once.
	ReleaseOccurrence(ctx context.Context, c ScheduleClaim) (bool, error)

	ClearScheduleMisfire(ctx context.Context, tenantID, id shared.ID) error
	CountScheduledWithoutNextRun(ctx context.Context) (int, []string, error)
}
