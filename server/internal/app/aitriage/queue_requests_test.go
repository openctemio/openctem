package aitriage

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func (h *egressHarness) press(f *vulnerability.Finding, person shared.ID, again bool) (*TriageResponse, error) {
	p := person.String()
	return h.svc.RequestTriage(context.Background(), TriageRequest{TenantID: h.tenantID.String(), FindingID: f.ID().String(),
		TriageType: "manual", UserID: &p, Again: again})
}

func (h *egressHarness) answer(t *testing.T, r *TriageResponse, f *vulnerability.Finding) {
	t.Helper()
	require.NoError(t, h.svc.ProcessTriage(context.Background(), shared.MustIDFromString(r.JobID), h.tenantID, f.ID()))
}

// A second press shows the last result when nothing that is sent has changed,
// and asks again when the finding, the model, the data class or the person says
// so. "Again" always asks.
func TestRequest_NothingChanged(t *testing.T) {
	h := newEgressHarness(t)
	a, b := shared.NewID(), shared.NewID()
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	first, err := h.press(f, a, false)
	require.NoError(t, err)
	require.Nil(t, first.Result)
	h.answer(t, first, f)

	same, err := h.press(f, b, false)
	require.NoError(t, err)
	require.NotNil(t, same.Result)
	require.Equal(t, first.JobID, same.Result.ID)
	require.NotNil(t, same.Result.CompletedAt)
	require.Len(t, h.queue.runs, 1)

	for name, change := range map[string]func(){
		"the finding's title": func() { f.SetTitle("SQL injection in the search form") },
		"the model":           func() { h.svc.llmFactory = fakeFactory{p: otherModel{h.llm}} },
		"the data class": func() {
			h.svc.SetUseCases(fakeUseCases{set: withMode(aidom.UseCaseSuggest, aidom.DataClassRestricted)})
		},
	} {
		change()
		r, err := h.press(f, a, false)
		require.NoError(t, err)
		require.Nil(t, r.Result, "changed: %s", name)
		h.answer(t, r, f)
		r, err = h.press(f, a, false)
		require.NoError(t, err)
		require.NotNil(t, r.Result, "after %s", name)
	}
	again, err := h.press(f, a, true)
	require.NoError(t, err)
	require.Nil(t, again.Result)
	// While it waits everybody joins it, also without "again".
	joined, err := h.press(f, b, false)
	require.NoError(t, err)
	require.True(t, joined.Joined)
	require.Equal(t, again.JobID, joined.JobID)
}

type otherModel struct{ *fakeLLM }

func (otherModel) Model() string { return "another-model" }

// Two results of different findings do not answer for each other, and a result
// from before the input was kept answers nothing.
func TestRequest_OnlyTheFindingsOwnResult(t *testing.T) {
	h := newEgressHarness(t)
	a := shared.NewID()
	one, two := h.finding(t, vulnerability.FindingSourceDAST, nil), h.finding(t, vulnerability.FindingSourceDAST, nil)
	r, err := h.press(one, a, false)
	require.NoError(t, err)
	h.answer(t, r, one)
	r, err = h.press(two, a, false)
	require.NoError(t, err)
	require.Nil(t, r.Result)

	old := h.pendingRow(t, two)
	require.NoError(t, old.MarkProcessing())
	require.NoError(t, old.MarkCompleted(aitriagedom.TriageAnalysis{SeverityAssessment: "high"}))
	h.queue.runs = nil
	r, err = h.press(two, a, false)
	require.NoError(t, err)
	require.Nil(t, r.Result)
}

// What the queue refuses reaches the person as it is, and nothing is written.
func TestRequest_Full(t *testing.T) {
	h := newEgressHarness(t)
	h.queue.err = &aitriagedom.QueueFullError{Person: true, Waiting: 100, Limit: 100}
	_, err := h.press(h.finding(t, vulnerability.FindingSourceDAST, nil), shared.NewID(), false)
	var full *aitriagedom.QueueFullError
	require.ErrorAs(t, err, &full)
	require.Empty(t, h.triage.rows)
}

// The person sees how many go before them and a rough time, and may take the
// request back until it starts.
func TestRequest_PlaceAndCancel(t *testing.T) {
	ctx := context.Background()
	h := newEgressHarness(t)
	a, b := shared.NewID(), shared.NewID()
	first, second := h.finding(t, vulnerability.FindingSourceDAST, nil), h.finding(t, vulnerability.FindingSourceDAST, nil)
	_, err := h.press(first, a, false)
	require.NoError(t, err)
	r, err := h.press(second, b, false)
	require.NoError(t, err)
	require.Equal(t, 1, *r.Waiting.Ahead)
	require.Equal(t, 60, r.Waiting.AboutSeconds, "40 seconds, on a connection others use too")
	require.True(t, r.Waiting.Mine)

	tid := h.tenantID.String()
	seen, err := h.svc.GetLatestTriageByFinding(ctx, tid, second.ID().String(), a)
	require.NoError(t, err)
	require.False(t, seen.Waiting.Mine)
	require.ErrorIs(t, h.svc.CancelRequest(ctx, tid, second.ID().String(), a), shared.ErrNotFound)
	require.NoError(t, h.svc.CancelRequest(ctx, tid, second.ID().String(), b))
	seen, err = h.svc.GetLatestTriageByFinding(ctx, tid, second.ID().String(), b)
	require.NoError(t, err)
	require.Equal(t, FailCanceled, seen.ErrorCode)
	require.Nil(t, seen.Waiting)
	require.NoError(t, h.svc.CancelRun(ctx, tid, first.ID().String(), a))
	require.ErrorIs(t, h.svc.CancelRun(ctx, tid, first.ID().String(), a), shared.ErrNotFound)
}

// What other organizations have on the connection shows in the time only, and
// there in steps. With nobody of their own before them no number is told.
func TestRequest_OthersOnTheConnection(t *testing.T) {
	h := newEgressHarness(t)
	f, a := h.finding(t, vulnerability.FindingSourceDAST, nil), shared.NewID()
	r, err := h.press(f, a, false)
	require.NoError(t, err)
	alone := *r.Waiting
	require.Nil(t, alone.Ahead)
	require.Equal(t, 60, alone.AboutSeconds)
	for others, want := range map[int]int{1: 60, 2: 60, 5: 120, 25: 600, 26: 600, 101: 3600, 2_000_000: 3600} {
		h.queue.others = others
		seen, err := h.svc.GetLatestTriageByFinding(context.Background(), h.tenantID.String(), f.ID().String(), a)
		require.NoError(t, err)
		now := *seen.Waiting
		require.Equal(t, want, now.AboutSeconds, "%d of others", others)
		now.AboutSeconds = alone.AboutSeconds
		require.Equal(t, alone, now)
	}
}

// Paused: what waits says so and shows no number; it is told apart from the
// organization that is not paused.
func TestRequest_Paused(t *testing.T) {
	ctx := context.Background()
	h := newEgressHarness(t)
	tid, a := h.tenantID.String(), shared.NewID()
	require.NoError(t, h.svc.PauseQueue(ctx, tid, a, true, ailimit.MayLoosen))
	r, err := h.press(h.finding(t, vulnerability.FindingSourceDAST, nil), a, false)
	require.NoError(t, err)
	require.Equal(t, aitriagedom.WaitPaused, r.Waiting.Reason)
	require.Nil(t, r.Waiting.Ahead)
	o, err := h.svc.QueueOf(ctx, tid)
	require.NoError(t, err)
	require.True(t, o.Paused)
	require.NoError(t, h.svc.PauseQueue(ctx, tid, a, false, ailimit.MayLoosen))
	o, err = h.svc.QueueOf(ctx, tid)
	require.NoError(t, err)
	require.False(t, o.Paused)
}

// Automatic findings without room stay marked and are analyzed once each when
// there is room; a mark ends without a call when the finding was closed or
// automatic triage was turned off.
func TestQueueWorker_MarkedFindings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 5, takes: time.Second})
		auto := func(on bool) {
			r.ai.mu.Lock()
			defer r.ai.mu.Unlock()
			r.ai.s.AutoTriageEnabled, r.ai.s.AutoTriageSeverities = on, []string{"high"}
		}
		auto(true)
		r.q.room = 3
		all := make([]*vulnerability.Finding, 8)
		for i := range all {
			all[i] = r.finding(t, vulnerability.FindingSourceDAST, nil)
			require.NoError(t, r.svc.EnqueueAutoTriage(t.Context(), r.tenantID, all[i].ID()))
		}
		require.Len(t, r.q.marks, 5)
		closed := all[7]
		require.NoError(t, closed.TransitionStatus(vulnerability.FindingStatusFalsePositive, "not real", nil))
		w := r.replica(t.Context())
		time.Sleep(time.Minute)
		require.EqualValues(t, 3, r.model.calls.Load())
		r.q.mu.Lock()
		r.q.room = 0 // there is room now
		r.q.mu.Unlock()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		require.Empty(t, r.q.marks)
		require.EqualValues(t, 7, r.model.calls.Load())

		again := r.finding(t, vulnerability.FindingSourceDAST, nil).ID()
		r.q.mu.Lock()
		r.q.marks = []aitriagedom.MarkedFinding{{Tenant: r.tenantID, Finding: again}}
		r.q.mu.Unlock()
		auto(false)
		time.Sleep(time.Minute)
		synctest.Wait()
		require.Empty(t, r.q.marks)
		require.EqualValues(t, 7, r.model.calls.Load())
		w.Stop()
	})
}

// A task the version before queued makes no call by itself: the row decides.
func TestQueueWorker_TaskFromBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second})
		run := r.press(aitriagedom.LanePress, shared.NewID())
		w := r.replica(t.Context())
		r.until(time.Minute, r.settled)
		require.NoError(t, w.ProcessTriage(t.Context(), run.Run, run.Tenant, run.Finding))
		time.Sleep(time.Minute)
		require.EqualValues(t, 1, r.model.calls.Load())
		w.Stop()
	})
}
