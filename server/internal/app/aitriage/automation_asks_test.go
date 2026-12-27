package aitriage

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// docs/specs/automation-ai-step.md R4: an automation asks with the rights its
// person has at that moment, never with somebody else's.
func TestAutomationAsks_WithTheRightsOfItsPerson(t *testing.T) {
	r := newWorkerRig(t, &smallModel{size: 1})
	owner := shared.NewID()
	f := r.finding(t, vulnerability.FindingSourceDAST, nil).ID()
	ask := func() error {
		_, err := r.svc.RequestTriage(t.Context(), TriageRequest{TenantID: r.tenantID.String(), FindingID: f.String(), Responsible: owner, Cause: "{}"})
		return err
	}
	require.ErrorIs(t, ask(), errRightsUnknown)
	r.svc.SetRequesterRights(r.rights)
	r.rights.gone[owner] = true
	require.ErrorIs(t, ask(), shared.ErrForbidden)
	r.rights.gone[owner], r.rights.err = false, errors.New("away")
	require.ErrorIs(t, ask(), r.rights.err)
	require.Empty(t, r.q.runs)
	r.rights.err = nil
	require.NoError(t, ask())
	require.Len(t, r.q.runs, 1)
	require.True(t, r.q.runs[0].Automatic)
	require.Equal(t, owner, r.q.runs[0].Responsible)
	require.Equal(t, "{}", r.q.runs[0].Cause)
}

// The rights are read again right before the call. Without them the run ends,
// unless a person who may ask waits for it too.
func TestQueueWorker_ThePersonOfAnAutomationLeft(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 3, takes: time.Second})
		here, left, colleague := shared.NewID(), shared.NewID(), shared.NewID()
		r.rights.gone[left] = true
		by := func(owner shared.ID, people ...shared.ID) *memRun {
			x := r.press(aitriagedom.LaneAutomatic, people...)
			x.Responsible = owner
			return x
		}
		ok, gone, joined := by(here), by(left), by(left, colleague)
		w := r.replica(t.Context())
		r.until(time.Minute, r.settled)
		require.Equal(t, aitriagedom.TriageStatusCompleted, ok.row.Status())
		require.Equal(t, FailRequesterGone, gone.row.ErrorMessage())
		require.Equal(t, aitriagedom.TriageStatusCompleted, joined.row.Status())
		require.EqualValues(t, 2, r.model.calls.Load())
		w.Stop()
	})
}

// Rights lost while the model answers: nothing is filed for the automation.
func TestAutomationAsks_RightsWhenTheResultIsUsed(t *testing.T) {
	r := newWorkerRig(t, &smallModel{size: 1})
	r.svc.SetRequesterRights(r.rights)
	owner, run := shared.NewID(), r.press(aitriagedom.LaneAutomatic)
	require.NoError(t, run.row.MarkProcessing())
	run.Responsible = owner
	c, f := run.ClaimedRun, r.findings[run.row.FindingID()]
	why := func() string { return r.svc.rightsNow(aitriagedom.WithClaim(t.Context(), c), r.tenantID, f, nil) }
	require.Empty(t, why())
	r.rights.gone[owner] = true
	require.Equal(t, aitriagedom.NotFiledRights, why())
	c.Responsible = shared.ID{} // automatic triage has no person to check
	require.Empty(t, why())
}

// R3: a request that had no room keeps its person and cause, is queued though
// automatic triage is off, and is dropped once the limit of the day is reached.
func TestAutomationAsks_MarkedUntilThereIsRoom(t *testing.T) {
	r := newWorkerRig(t, &smallModel{size: 1})
	r.svc.SetRequesterRights(r.rights)
	owner := shared.NewID()
	r.q.room = 1
	first, second := r.finding(t, vulnerability.FindingSourceDAST, nil).ID(), r.finding(t, vulnerability.FindingSourceDAST, nil).ID()
	for _, f := range []shared.ID{first, second} {
		_, err := r.svc.RequestTriage(t.Context(), TriageRequest{TenantID: r.tenantID.String(), FindingID: f.String(), Responsible: owner, Cause: "{}"})
		require.NoError(t, err)
	}
	mark := aitriagedom.MarkedFinding{Tenant: r.tenantID, Finding: second, Responsible: owner, Cause: "{}"}
	require.Equal(t, []aitriagedom.MarkedFinding{mark}, r.q.marks)
	r.q.room = 0
	require.NoError(t, r.svc.fillOne(t.Context(), mark))
	require.Empty(t, r.q.marks)
	require.Len(t, r.q.runs, 2)
	require.Equal(t, owner, r.q.runs[1].Responsible)
	require.Equal(t, "{}", r.q.runs[1].Cause)

	third := mark
	third.Finding = r.finding(t, vulnerability.FindingSourceDAST, nil).ID()
	r.q.marks, r.q.limit = []aitriagedom.MarkedFinding{third}, true
	require.NoError(t, r.svc.fillOne(t.Context(), third))
	require.Empty(t, r.q.marks)
	require.Len(t, r.q.runs, 2)
}

// causes keeps the cause of the run each event belongs to.
type causes struct{ seen []string }

func (c *causes) DispatchAITriageCompleted(ctx context.Context, _, _, _ shared.ID, _ map[string]any) {
	x, _ := aitriagedom.ClaimOf(ctx)
	c.seen = append(c.seen, "completed "+x.Cause)
}

func (c *causes) DispatchAITriageFailed(ctx context.Context, _, _, _ shared.ID, _ string) {
	x, _ := aitriagedom.ClaimOf(ctx)
	c.seen = append(c.seen, "failed "+x.Cause)
}

// R1: the event of a finished and of a failed run belongs to its claimed run.
func TestQueueWorker_EventsCarryTheCause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second})
		seen := &causes{}
		r.svc.SetWorkflowDispatcher(seen)
		here, left := shared.NewID(), shared.NewID()
		r.rights.gone[left] = true
		for cause, owner := range map[string]shared.ID{"a": here, "b": left} {
			x := r.press(aitriagedom.LaneAutomatic)
			x.Cause, x.Responsible = cause, owner
		}
		w := r.replica(t.Context())
		r.until(time.Minute, r.settled)
		w.Stop()
		slices.Sort(seen.seen)
		require.Equal(t, []string{"completed a", "failed b"}, seen.seen)
	})
}
