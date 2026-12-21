package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// recordingCommandRepo records which recovery/expiry methods Reconcile calls.
type recordingCommandRepo struct {
	calledFindQueueExpiredPlatformJobs bool

	releasedPending       int64
	failExhaustedCommands int64
}

func (r *recordingCommandRepo) ReleasePendingFromUnavailableSensors(context.Context) (int64, error) {
	return r.releasedPending, nil
}

func (r *recordingCommandRepo) FindQueueExpiredPlatformJobs(_ context.Context, _ int) ([]*command.Command, error) {
	r.calledFindQueueExpiredPlatformJobs = true
	return nil, nil
}

func (r *recordingCommandRepo) FailExhaustedCommands(_ context.Context, _ int) (int64, error) {
	return r.failExhaustedCommands, nil
}

// --- remaining command.Repository surface: unused by JobRecoveryController ---

func (r *recordingCommandRepo) Create(context.Context, *command.Command) error { return nil }
func (r *recordingCommandRepo) GetByID(context.Context, shared.ID) (*command.Command, error) {
	return nil, nil
}

func (r *recordingCommandRepo) GetByTenantAndID(context.Context, shared.ID, shared.ID) (*command.Command, error) {
	return nil, nil
}

func (r *recordingCommandRepo) GetPendingForSensor(context.Context, shared.ID, *shared.ID, []string, int) ([]*command.Command, error) {
	return nil, nil
}

func (r *recordingCommandRepo) ClaimForSensor(context.Context, shared.ID, shared.ID, string) (bool, error) {
	return false, nil
}

func (r *recordingCommandRepo) List(context.Context, command.Filter, pagination.Pagination) (pagination.Result[*command.Command], error) {
	return pagination.Result[*command.Command]{}, nil
}
func (r *recordingCommandRepo) Update(context.Context, *command.Command) error     { return nil }
func (r *recordingCommandRepo) Delete(context.Context, shared.ID, shared.ID) error { return nil }
func (r *recordingCommandRepo) FindExpired(context.Context) ([]*command.Command, error) {
	return nil, nil
}

func (r *recordingCommandRepo) CountActivePlatformJobsByTenant(context.Context, shared.ID) (int, error) {
	return 0, nil
}

func (r *recordingCommandRepo) CountQueuedPlatformJobsByTenant(context.Context, shared.ID) (int, error) {
	return 0, nil
}
func (r *recordingCommandRepo) CountQueuedPlatformJobs(context.Context) (int, error) { return 0, nil }
func (r *recordingCommandRepo) GetQueuedPlatformJobs(context.Context, int) ([]*command.Command, error) {
	return nil, nil
}

func (r *recordingCommandRepo) UpdateQueuePriorities(context.Context) (int64, error) { return 0, nil }

func (r *recordingCommandRepo) ListPlatformJobsByTenant(context.Context, shared.ID, pagination.Pagination) (pagination.Result[*command.Command], error) {
	return pagination.Result[*command.Command]{}, nil
}

func (r *recordingCommandRepo) ListPlatformJobsAdmin(context.Context, *shared.ID, *shared.ID, *command.CommandStatus, pagination.Pagination) (pagination.Result[*command.Command], error) {
	return pagination.Result[*command.Command]{}, nil
}

func (r *recordingCommandRepo) GetPlatformJobsBySensor(context.Context, shared.ID, *command.CommandStatus) ([]*command.Command, error) {
	return nil, nil
}

func (r *recordingCommandRepo) GetStatsByTenant(context.Context, shared.ID) (command.CommandStats, error) {
	return command.CommandStats{}, nil
}

func (r *recordingCommandRepo) CancelByScanRunID(context.Context, shared.ID, shared.ID) (int64, error) {
	return 0, nil
}

var _ command.Repository = (*recordingCommandRepo)(nil)

// NOTE: this file used to also assert that Reconcile never calls
// CommandRepository.ExpireOldCommands — a raw `UPDATE commands SET
// status='expired' WHERE status='pending' AND expires_at < NOW()` that ran on
// the same 60s tick over a strict subset of the rows FindExpired matches, with
// no scan workflow notification. Whenever it won that race, FindExpired no longer
// matched the row and the owning run was never told its step died.
//
// ExpireOldCommands has since been deleted from command.Repository, its postgres
// implementation and the command service, so the guarantee is now enforced by
// the compiler rather than by a test. app/command.ExpirationChecker is the only
// expiry path and it calls scanrun.OnStepFailed(..., "COMMAND_EXPIRED").

// TestJobRecoveryController_DoesNotExpirePlatformJobs pins the same removal one
// step over, for the platform-job queue.
//
// This controller used to run a raw `UPDATE commands SET status='expired' ...
// WHERE is_platform_job AND status='pending' AND queued_at < ...`. Platform jobs
// are created by scan/scan workflow dispatch carrying scan_run_id + step_key and
// with expires_at NULL, so FindExpired never covered them: that raw UPDATE was
// the only thing that ever reaped them, and it notified nobody. The step stayed
// 'queued' until ScanTimeoutController eventually reported a generic timeout
// instead of "expired in queue".
//
// Expiry now belongs to app/command.ExpirationChecker, which calls
// scanrun.OnStepFailed(..., "PLATFORM_JOB_EXPIRED_IN_QUEUE"). Reconcile must
// not expire platform jobs itself — not even by reading the candidates.
func TestJobRecoveryController_DoesNotExpirePlatformJobs(t *testing.T) {
	repo := &recordingCommandRepo{}
	c := NewJobRecoveryController(repo, &JobRecoveryControllerConfig{
		Logger: logger.NewNop(),
	})

	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	if repo.calledFindQueueExpiredPlatformJobs {
		t.Fatal("JobRecoveryController.Reconcile expired platform jobs: expiring a platform " +
			"job here cannot call pipeline OnStepFailed, so the owning run is left waiting on a " +
			"step that is already dead - app/command.ExpirationChecker owns this")
	}
}

// TestJobRecoveryController_ReportsOnlyItsOwnWork guards the item count after the
// removals: no expiry result — neither the tenant-command expiry that
// ExpireOldCommands used to return nor any platform-job expiry — may be folded
// into this controller's count.
func TestJobRecoveryController_ReportsOnlyItsOwnWork(t *testing.T) {
	repo := &recordingCommandRepo{
		releasedPending:       8,
		failExhaustedCommands: 4,
	}
	c := NewJobRecoveryController(repo, &JobRecoveryControllerConfig{Logger: logger.NewNop()})

	got, err := c.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if want := 12; got != want {
		t.Fatalf("processed count = %d, want %d (an inflated count means a foreign expiry path is still counted here)", got, want)
	}
}

// exhaustingCommandRepo also implements command.ExhaustedFailer.
type exhaustingCommandRepo struct {
	recordingCommandRepo
	exhausted []*command.Command
}

func (r *exhaustingCommandRepo) FailExhaustedCommandsReturning(context.Context, int) ([]*command.Command, error) {
	return r.exhausted, nil
}

type stepFailure struct{ runID, stepKey, msg, code string }

type recordingSteps struct{ got []stepFailure }

func (s *recordingSteps) OnStepFailed(_ context.Context, _ shared.ID, runID, stepKey, msg, code string) error {
	s.got = append(s.got, stepFailure{runID, stepKey, msg, code})
	return nil
}

// A poison command (dispatch attempts exhausted) used to be failed by a raw
// UPDATE that told nobody: its run hung until the run timeout and then said
// "no result reported before timeout". Now its step fails with the reason.
func TestJobRecovery_ExhaustedCommandFailsItsPipelineStep(t *testing.T) {
	runID := shared.NewID().String()
	repo := &exhaustingCommandRepo{exhausted: []*command.Command{
		{ID: shared.NewID(), DispatchAttempts: 3,
			Payload: []byte(`{"scan_run_id":"` + runID + `","step_key":"quick_scan"}`)},
		{ID: shared.NewID(), DispatchAttempts: 3, Payload: []byte(`{"kind":"not a pipeline command"}`)},
	}}
	steps := &recordingSteps{}
	c := NewJobRecoveryController(repo, &JobRecoveryControllerConfig{Logger: logger.NewNop()})
	c.SetStepFailureNotifier(steps)

	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(steps.got) != 1 {
		t.Fatalf("pipeline notified %d times, want 1 (the pipeline command only)", len(steps.got))
	}
	if got := steps.got[0]; got.runID != runID || got.stepKey != "quick_scan" || got.code != "COMMAND_EXHAUSTED" {
		t.Fatalf("notified %+v, want run %s step quick_scan code COMMAND_EXHAUSTED", got, runID)
	}
}

// leaseCommandRepo records the lease steps of a pass.
type leaseCommandRepo struct {
	recordingCommandRepo
	extended, requeued int
	failReap           bool
}

func (r *leaseCommandRepo) ExtendExpiredLeases(_ context.Context, maxAge time.Duration) (int64, error) {
	if maxAge != command.MaxPlatformGapExtension {
		return 0, errors.New("unexpected bound")
	}
	r.extended++
	return 0, nil
}

func (r *leaseCommandRepo) RequeueExpiredLeases(context.Context) ([]command.RequeuedCommand, error) {
	if r.failReap {
		return nil, errors.New("database unreachable")
	}
	r.requeued++
	return nil, nil
}

// A platform outage longer than a lease used to cost every job in flight:
// no sensor could renew while the API was away, so the first pass after it
// re-queued them all and they ran again from zero. The first pass of a
// process, and a pass that follows a long gap, now extend the expired
// leases instead; normal passes re-queue as before.
func TestJobRecovery_PlatformGapExtendsInsteadOfRequeue(t *testing.T) {
	repo := &leaseCommandRepo{}
	c := NewJobRecoveryController(repo, &JobRecoveryControllerConfig{Logger: logger.NewNop()})
	clock := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return clock }
	pass := func() {
		t.Helper()
		if _, err := c.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	pass() // first pass since start: a gap of unknown length
	if repo.extended != 1 || repo.requeued != 0 {
		t.Fatalf("first pass: extended %d requeued %d, want 1/0", repo.extended, repo.requeued)
	}
	clock = clock.Add(time.Minute)
	pass()
	if repo.extended != 1 || repo.requeued != 1 {
		t.Fatalf("on-time pass: extended %d requeued %d, want 1/1", repo.extended, repo.requeued)
	}
	clock = clock.Add(5 * time.Minute) // the process stalled
	pass()
	if repo.extended != 2 || repo.requeued != 1 {
		t.Fatalf("pass after a stall: extended %d requeued %d, want 2/1", repo.extended, repo.requeued)
	}

	// The database fails a pass: the next one, a minute later, still counts
	// the gap from the last pass that worked.
	clock = clock.Add(time.Minute)
	repo.failReap = true
	pass()
	repo.failReap = false
	clock = clock.Add(time.Minute)
	pass()
	if repo.extended != 3 {
		t.Fatalf("pass after a failed pass: extended %d, want 3", repo.extended)
	}
}
