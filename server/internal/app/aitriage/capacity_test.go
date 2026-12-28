package aitriage

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// smallModel answers `size` questions at once and gives up on the rest, as a
// model server that is asked too much does.
type smallModel struct {
	size      int64
	takes     time.Duration
	now, most atomic.Int64
	calls     atomic.Int64
	// fail, when set, answers call n (from 0) with an error.
	fail func(n int64) error
	// breaksOn: a question with this text gets an error of the server each time.
	breaksOn string
	// hangs: no answer until the caller gives up.
	hangs bool
	// says is the answer; empty = an ordinary one.
	says string
	// costs is what an answer takes of the month; 0 = 2 tokens.
	costs int
	// ground answers the question of an AI check, and that of a press for evidence.
	ground string
}

func (*smallModel) Name() string    { return "small" }
func (*smallModel) Model() string   { return "small-1" }
func (*smallModel) Validate() error { return nil }
func (m *smallModel) Complete(ctx context.Context, r llm.CompletionRequest) (*llm.CompletionResponse, error) {
	n := m.now.Add(1)
	defer m.now.Add(-1)
	for top := m.most.Load(); n > top && !m.most.CompareAndSwap(top, n); top = m.most.Load() {
	}
	call := m.calls.Add(1) - 1
	if m.hangs {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	time.Sleep(m.takes)
	if n > m.size {
		return nil, llm.ErrTimeout
	}
	if m.breaksOn != "" && strings.Contains(r.UserPrompt, m.breaksOn) {
		return nil, llm.ErrUnavailable
	}
	if m.fail != nil {
		if err := m.fail(call); err != nil {
			return nil, err
		}
	}
	content := cmp.Or(m.says, validTriageJSON)
	switch {
	case m.ground != "" && asksForGround(r):
		content = m.ground
	case asksAgain(r):
		content = agrees
	}
	return &llm.CompletionResponse{Content: content, PromptTokens: 1, CompletionTokens: 1, TotalTokens: cmp.Or(m.costs, 2)}, nil
}

// queue runs the attempts of a row as the job queue does: a waiting attempt
// again without counting it, a failed one until the attempts are used up.
func queue(svc *AITriageService, tenantID shared.ID, row *aitriagedom.TriageResult) (attempts int, err error) {
	for failed := 0; ; {
		ctx := aitriagedom.WithRetried(aitriagedom.WithRetriesLeft(context.Background(), failed < 3), failed)
		err = svc.ProcessTriage(ctx, row.ID(), tenantID, row.FindingID())
		var wait *aitriagedom.WaitsError
		switch {
		case errors.As(err, &wait):
			time.Sleep(2 * time.Millisecond)
		case err == nil, errors.Is(err, aitriagedom.ErrTriageFailed):
			return failed + 1, err
		default:
			failed++
		}
	}
}

// 30 people press at the same moment, the model answers two at once, and two API
// replicas work: everybody gets an answer, and the model never has more than two.
func TestCapacity_ThirtyPeopleOneSmallModel(t *testing.T) {
	h := newEgressHarness(t)
	model, store := &smallModel{size: 2, takes: 3 * time.Millisecond}, llm.NewMemoryPlaces()
	h.svc.llmFactory = fakeFactory{p: llm.WithPlaces(model, store, "own:1", 2)}
	other := *h.svc // the second replica: its own service, the same rows and store
	other.llmFactory = fakeFactory{p: llm.WithPlaces(model, store, "own:1", 2)}
	replicas := []*AITriageService{h.svc, &other}

	rows := make([]*aitriagedom.TriageResult, 30)
	for i := range rows {
		rows[i] = h.pendingRow(t, h.finding(t, vulnerability.FindingSourceDAST, nil))
	}
	var wg sync.WaitGroup
	for i, row := range rows {
		wg.Go(func() {
			if n, err := queue(replicas[i%2], h.tenantID, row); err != nil || n != 1 {
				t.Errorf("row %d: %v after %d attempts", i, err, n)
			}
		})
	}
	wg.Wait()
	for i, row := range rows {
		if row.Status() != aitriagedom.TriageStatusCompleted {
			t.Errorf("row %d: %s %s", i, row.Status(), row.ErrorMessage())
		}
	}
	if model.most.Load() > 2 || model.calls.Load() != 30 {
		t.Errorf("%d calls, %d at once", model.calls.Load(), model.most.Load())
	}
}

// What a call costs is counted after it, so calls at the same time can pass the
// month's limit. A run takes its place before it looks at the budget: they pass it
// by one call per place at most, however many wait and on however many replicas.
func TestCapacity_TheMonthIsPassedByOneCallPerPlaceAtMost(t *testing.T) {
	const places, month = 3, 100_000
	h := newEgressHarness(t)
	h.svc.SetBudgetService(NewBudgetService(&memBudget{limit: month, used: map[shared.ID]int64{}}, BudgetServiceConfig{Enabled: true}, logger.NewNop()))
	model, store := &smallModel{size: places, takes: 3 * time.Millisecond, costs: month}, llm.NewMemoryPlaces()
	h.svc.llmFactory = fakeFactory{p: llm.WithPlaces(model, store, "own:1", places)}
	other := *h.svc
	other.llmFactory = fakeFactory{p: llm.WithPlaces(model, store, "own:1", places)}
	replicas := []*AITriageService{h.svc, &other}
	var wg sync.WaitGroup
	for i := range 40 {
		row := h.pendingRow(t, h.finding(t, vulnerability.FindingSourceDAST, nil))
		wg.Go(func() { _, _ = queue(replicas[i%2], h.tenantID, row) })
	}
	wg.Wait()
	if n := model.calls.Load(); n < 1 || n > places {
		t.Errorf("%d calls with a month for one, want at most %d", n, places)
	}
}

// The same people on an own model that needs 20 seconds for an answer, by a clock
// that runs fast: they press within 2 minutes, and all have their answer about
// 3 minutes after the last one pressed. Both places work all the time.
func TestCapacity_ThirtyPeopleHowLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newEgressHarness(t)
		model := &smallModel{size: 2, takes: 20 * time.Second}
		h.svc.llmFactory = fakeFactory{p: llm.WithPlaces(model, llm.NewMemoryPlaces(), "own:1", 2)}
		began := time.Now()
		waited := make([]time.Duration, 30)
		rows := make([]*aitriagedom.TriageResult, len(waited))
		for i := range rows {
			rows[i] = h.pendingRow(t, h.finding(t, vulnerability.FindingSourceDAST, nil))
		}
		var wg sync.WaitGroup
		for i, row := range rows {
			wg.Go(func() {
				time.Sleep(time.Duration(i) * 4 * time.Second)
				pressed := time.Now()
				for {
					ctx := aitriagedom.WithRetriesLeft(context.Background(), true)
					err := h.svc.ProcessTriage(ctx, row.ID(), h.tenantID, row.FindingID())
					var wait *aitriagedom.WaitsError
					if !errors.As(err, &wait) {
						if err != nil {
							t.Errorf("row %d: %v", i, err)
						}
						break
					}
					// As the job queue does it, and its look once a second.
					time.Sleep(wait.Again().Truncate(time.Second) + time.Second)
				}
				waited[i] = time.Since(pressed)
			})
		}
		wg.Wait()
		all := time.Since(began)
		slices.Sort(waited)
		t.Logf("all after %s, median %s, longest %s", all, waited[15], waited[29])
		// 30 answers of 20 seconds, two at once, are 5 minutes from the first press.
		if all > 6*time.Minute || waited[15] > 3*time.Minute || model.most.Load() != 2 || model.calls.Load() != 30 {
			t.Errorf("all after %s, median %s, %d calls, %d at once", all, waited[15], model.calls.Load(), model.most.Load())
		}
	})
}

// A run without a place is not started: nothing is read or built for it, it
// holds no worker, and nobody is told that it runs.
func TestCapacity_WithoutAPlaceTheRowStaysAsItIs(t *testing.T) {
	h := newEgressHarness(t)
	store := llm.NewMemoryPlaces()
	h.svc.llmFactory = fakeFactory{p: llm.WithPlaces(h.llm, store, "c", 1)}
	_, _, err := store.Enter(context.Background(), "c", "someone", 1, true, time.Minute)
	require.NoError(t, err)
	row := h.pendingRow(t, h.finding(t, vulnerability.FindingSourceDAST, nil))
	began := time.Now()
	err = h.svc.ProcessTriage(aitriagedom.WithRetriesLeft(context.Background(), false), row.ID(), h.tenantID, row.FindingID())
	var wait *aitriagedom.WaitsError
	require.ErrorAs(t, err, &wait)
	require.Positive(t, wait.After)
	require.Less(t, time.Since(began), time.Second)
	require.Equal(t, aitriagedom.TriageStatusPending, row.Status())
	require.Zero(t, h.llm.calls)
}

func TestCapacity_WhatAnErrorCosts(t *testing.T) {
	always := func(err error) func(int64) error { return func(int64) error { return err } }
	times := func(n int64, err error) func(int64) error {
		return func(i int64) error {
			if i < n {
				return err
			}
			return nil
		}
	}
	for name, tc := range map[string]struct {
		fail     func(int64) error
		code     string // "" = an answer
		calls    int64
		attempts int
	}{
		"no answer in time, once":      {times(1, llm.ErrTimeout), "", 2, 2},
		"no answer in time, again":     {always(llm.ErrTimeout), FailTimeout, 2, 2},
		"a server error every time":    {always(errors.New("server error: status 500")), FailUnavailable, 4, 4},
		"the key is refused":           {always(errors.New("status 401")), FailAuth, 1, 1},
		"away, then back: no attempt":  {times(1, llm.ErrUnavailable), "", 2, 1},
		"overloaded, then not so much": {times(1, llm.ErrRateLimited), "", 2, 1},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEgressHarness(t)
			model := &smallModel{size: 5, fail: tc.fail}
			// A store whose hold ends at once: the queue's waiting is not under test.
			h.svc.llmFactory = fakeFactory{p: llm.WithPlaces(model, shortHold{llm.NewMemoryPlaces()}, "c", 5)}
			row := h.pendingRow(t, h.finding(t, vulnerability.FindingSourceDAST, nil))
			n, _ := queue(h.svc, h.tenantID, row)
			require.Equal(t, tc.code, row.ErrorMessage())
			require.Equal(t, tc.calls, model.calls.Load())
			require.Equal(t, tc.attempts, n)
		})
	}
}

// brokenStore is Redis that cannot be read.
type brokenStore struct{ llm.PlaceStore }

func (brokenStore) Enter(context.Context, string, string, int, bool, time.Duration) (time.Duration, bool, error) {
	return 0, false, errors.New("connection refused")
}

// While the places cannot be read, no call goes out and no run fails.
func TestCapacity_WithoutTheCountRunsWait(t *testing.T) {
	h := newEgressHarness(t)
	h.svc.llmFactory = fakeFactory{p: llm.WithPlaces(h.llm, brokenStore{}, "c", 5)}
	row := h.pendingRow(t, h.finding(t, vulnerability.FindingSourceDAST, nil))
	for range 10 {
		err := h.svc.ProcessTriage(aitriagedom.WithRetriesLeft(context.Background(), false), row.ID(), h.tenantID, row.FindingID())
		var wait *aitriagedom.WaitsError
		require.ErrorAs(t, err, &wait)
		require.Positive(t, wait.After)
	}
	require.Equal(t, aitriagedom.TriageStatusPending, row.Status())
	require.Zero(t, h.llm.calls)
}

type shortHold struct{ llm.PlaceStore }

func (shortHold) Down(context.Context, string, time.Duration, time.Duration) (time.Duration, error) {
	return 1, nil
}

// A run that waits is not stuck, however long the queue is; after a day it ends
// and says why. A run that started and stopped answering is stuck.
func TestRecovery_WaitingIsNotStuck(t *testing.T) {
	h := newEgressHarness(t)
	repo := &recoveryRepo{fakeTriageRepo: h.triage, failed: map[shared.ID]string{}}
	h.svc.triageRepo = repo
	row := func(age time.Duration, started bool) *aitriagedom.TriageResult {
		r := h.pendingRow(t, h.finding(t, vulnerability.FindingSourceDAST, nil))
		if started {
			require.NoError(t, r.MarkProcessing())
		}
		repo.age = append(repo.age, agedRow{r, age})
		return r
	}
	waiting, forgotten := row(23*time.Hour, false), row(25*time.Hour, false)
	running, dead := row(time.Minute, true), row(20*time.Minute, true)
	_, err := h.svc.RecoverStuckJobs(context.Background(), RecoverStuckJobsInput{})
	require.NoError(t, err)
	require.Equal(t, map[shared.ID]string{forgotten.ID(): FailWaitedTooLong, dead.ID(): FailStuck}, repo.failed)
	require.NotContains(t, repo.failed, waiting.ID())
	require.NotContains(t, repo.failed, running.ID())
}

type agedRow struct {
	row *aitriagedom.TriageResult
	age time.Duration
}

type recoveryRepo struct {
	*fakeTriageRepo
	age    []agedRow
	failed map[shared.ID]string
}

func (r *recoveryRepo) find(status aitriagedom.TriageStatus, older time.Duration) (out []*aitriagedom.TriageResult, _ error) {
	for _, a := range r.age {
		if a.row.Status() == status && a.age > older {
			out = append(out, a.row)
		}
	}
	return out, nil
}

func (r *recoveryRepo) FindStuckJobs(_ context.Context, d time.Duration, _ int) ([]*aitriagedom.TriageResult, error) {
	return r.find(aitriagedom.TriageStatusProcessing, d)
}

func (r *recoveryRepo) FindExpiredWaiting(_ context.Context, d time.Duration, _ int) ([]*aitriagedom.TriageResult, error) {
	return r.find(aitriagedom.TriageStatusPending, d)
}

func (r *recoveryRepo) MarkStuckAsFailed(_ context.Context, _, id shared.ID, code string) (bool, error) {
	r.failed[id] = code
	return true, nil
}

// A triage that asks twice finishes at a model with one place: the second
// question is asked from the place the run holds, and does not wait for it.
func TestCapacity_TheSecondQuestionUsesTheSamePlace(t *testing.T) {
	h := newEgressHarness(t)
	h.svc.SetUseCases(fakeUseCases{set: autoApply()})
	proposer := &countingProposer{}
	h.svc.SetFalsePositiveProposer(proposer)
	h.llm.resp, h.llm.second = fpTriageAs(vulnerability.SeverityMedium), `{"false_positive":true,"severity":"info"}`
	store := llm.NewMemoryPlaces()
	h.svc.llmFactory = fakeFactory{p: llm.WithPlaces(h.llm, store, "own:1", 1)}
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	require.NoError(t, f.UpdateSeverity(vulnerability.SeverityMedium))
	f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0) // the evidence of the verdict

	row := h.pendingRow(t, f)
	done := make(chan error, 1)
	go func() {
		ctx := aitriagedom.WithRetriesLeft(context.Background(), true)
		done <- h.svc.ProcessTriage(ctx, row.ID(), h.tenantID, f.ID())
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("the second question waits for the place its own run holds")
	}
	require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
	require.Equal(t, 2, h.llm.calls)
	require.Equal(t, 1, proposer.n, "the second question was answered")

	// The place is free again.
	after, _, err := store.Enter(context.Background(), "own:1", "next", 1, true, time.Second)
	require.NoError(t, err)
	require.Zero(t, after)
}
