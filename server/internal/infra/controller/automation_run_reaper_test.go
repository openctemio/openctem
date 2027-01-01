package controller

import (
	"context"
	"testing"
	"time"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeRunRecovery struct {
	in      automationdom.RecoverRunsInput
	before  time.Time
	waiting []automationdom.RunRef
}

func (f *fakeRunRecovery) RecoverRuns(_ context.Context, in automationdom.RecoverRunsInput) (automationdom.RecoveredRuns, error) {
	f.in = in
	return automationdom.RecoveredRuns{Failed: 2, Continued: 1}, nil
}

func (f *fakeRunRecovery) WaitingRuns(_ context.Context, before time.Time, _ int) ([]automationdom.RunRef, error) {
	f.before = before
	return f.waiting, nil
}

type continued []automationdom.RunRef

func (c *continued) ContinueIfIdle(tenantID, runID shared.ID) {
	*c = append(*c, automationdom.RunRef{TenantID: tenantID, ID: runID})
}

// The controller settles lost runs with their reasons and starts the waiting
// ones for their own organization.
func TestAutomationRunReaper_RecoversAndStartsWaitingRuns(t *testing.T) {
	ref := automationdom.RunRef{TenantID: shared.NewID(), ID: shared.NewID()}
	repo, runner := &fakeRunRecovery{waiting: []automationdom.RunRef{ref}}, &continued{}
	c := NewAutomationRunReaper(repo, runner, nil)
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	n, err := c.Reconcile(context.Background())
	if err != nil || n != 3 {
		t.Fatalf("Reconcile = %d, %v", n, err)
	}
	if !repo.in.StartedBefore.Equal(now.Add(-10*time.Minute)) || !repo.in.PendingBefore.Equal(now.Add(-24*time.Hour)) ||
		!repo.before.Equal(now.Add(-2*time.Minute)) || repo.in.UnsafeReason == "" || repo.in.RepeatReason == "" || repo.in.ExpiredReason == "" {
		t.Fatalf("cutoffs or reasons: %+v, waiting before %s", repo.in, repo.before)
	}
	if len(*runner) != 1 || (*runner)[0] != ref {
		t.Fatalf("continued %v, want %v", *runner, ref)
	}
	if !c.Exclusive() || c.Interval() != time.Minute {
		t.Fatal("the reaper runs on one replica every minute")
	}
}
