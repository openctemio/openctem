package aitriage

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// memQueue is the queue in memory, with the real order. The database tests
// check the store itself.
type memQueue struct {
	mu     sync.Mutex
	runs   []*memRun
	turns  *aitriagedom.Turns
	store  *fakeTriageRepo // where Ask writes its rows
	err    error           // of Ask
	room   int             // for automatic runs; 0 = no limit
	marks  []aitriagedom.MarkedFinding
	paused map[string]time.Time
	limit  bool // automations have asked often enough
	others int  // runs of other organizations before every run
}

type memRun struct {
	aitriagedom.ClaimedRun
	row     *aitriagedom.TriageResult
	lane    aitriagedom.Lane
	person  shared.ID
	people  []shared.ID
	due     time.Time
	until   time.Time
	asked   time.Time
	reasons []string
}

func (q *memQueue) add(row *aitriagedom.TriageResult, lane aitriagedom.Lane, people ...shared.ID) *memRun {
	q.mu.Lock()
	defer q.mu.Unlock()
	r := &memRun{row: row, lane: lane, people: people, due: time.Now(), asked: time.Now()}
	r.Run, r.Tenant, r.Finding, r.Automatic = row.ID(), row.TenantID(), row.FindingID(), lane == aitriagedom.LaneAutomatic
	r.Check = lane == aitriagedom.LaneCheck
	if len(people) > 0 {
		r.person = people[0]
	}
	q.runs = append(q.runs, r)
	return r
}

func (q *memQueue) waiting(r *memRun) bool {
	return r.row.Status() == aitriagedom.TriageStatusPending && !r.due.After(time.Now())
}

func (q *memQueue) Claim(_ context.Context, _ string, n int) (out []aitriagedom.ClaimedRun, _ error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for range n {
		var groups []aitriagedom.Waiting
		var first []*memRun
		for _, r := range q.runs {
			if !q.waiting(r) {
				continue
			}
			i := slices.IndexFunc(groups, func(g aitriagedom.Waiting) bool {
				return g.Lane == r.lane && g.Tenant == r.Tenant && g.Person == r.person
			})
			if i < 0 {
				i, first = len(groups), append(first, r)
				groups = append(groups, aitriagedom.Waiting{Lane: r.lane, Tenant: r.Tenant, Person: r.person, Oldest: r.asked})
			}
			groups[i].Count++
		}
		i := q.turns.Next(groups)
		if i < 0 {
			break
		}
		r := first[i]
		if err := r.row.MarkProcessing(); err != nil {
			return nil, err
		}
		r.Claim++
		r.until = time.Now().Add(aitriagedom.ClaimLease)
		out = append(out, r.ClaimedRun)
	}
	return out, nil
}

func (q *memQueue) of(c aitriagedom.ClaimedRun) *memRun {
	for _, r := range q.runs {
		if r.Run == c.Run && r.Claim == c.Claim && r.row.Status() == aitriagedom.TriageStatusProcessing {
			return r
		}
	}
	return nil
}

func (q *memQueue) Renew(_ context.Context, c aitriagedom.ClaimedRun) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r := q.of(c)
	if r != nil {
		r.until = time.Now().Add(aitriagedom.ClaimLease)
	}
	return r != nil, nil
}

func (q *memQueue) PutBack(_ context.Context, c aitriagedom.ClaimedRun, after time.Duration, reason string, failed bool) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if r := q.of(c); r != nil {
		r.due, r.reasons = time.Now().Add(after), append(r.reasons, reason)
		if failed {
			r.Failed++
		}
		return r.row.ReleaseForRetry()
	}
	return nil
}

func (q *memQueue) WakeHeld(_ context.Context, tenant shared.ID, reason string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, r := range q.runs {
		if n := len(r.reasons); r.Tenant == tenant && n > 0 && r.reasons[n-1] == reason && r.row.Status() == aitriagedom.TriageStatusPending {
			r.due = time.Now()
		}
	}
	return nil
}

func (q *memQueue) Connections(context.Context) ([]aitriagedom.QueuedConnection, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, r := range q.runs {
		if q.waiting(r) {
			return []aitriagedom.QueuedConnection{{Connection: "platform", Tenants: []shared.ID{r.Tenant}}}, nil
		}
	}
	return nil, nil
}

func (q *memQueue) ReturnDead(context.Context) (_, back []aitriagedom.ClaimedRun, _ error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, r := range q.runs {
		if r.row.Status() == aitriagedom.TriageStatusProcessing && r.until.Before(time.Now()) {
			r.Failed++
			r.due = time.Now()
			_ = r.row.ReleaseForRetry()
			back = append(back, r.ClaimedRun)
		}
	}
	return nil, back, nil
}

func (q *memQueue) People(_ context.Context, c aitriagedom.ClaimedRun) ([]shared.ID, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.of(c).people), nil
}

func (q *memQueue) Keep(_ context.Context, c aitriagedom.ClaimedRun, people []shared.ID) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.of(c).people = people
	return nil
}

func (*memQueue) Unassigned(context.Context, int) ([]aitriagedom.ClaimedRun, error) { return nil, nil }
func (*memQueue) Assign(context.Context, shared.ID, shared.ID, string) error        { return nil }

func (q *memQueue) live(finding shared.ID) *memRun {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, r := range q.runs {
		if st := r.row.Status(); r.Finding == finding && (st == aitriagedom.TriageStatusPending || st == aitriagedom.TriageStatusProcessing) {
			return r
		}
	}
	return nil
}

func (q *memQueue) Ask(ctx context.Context, tenant, person shared.ID, in []aitriagedom.QueueRequest) (out []aitriagedom.QueuedRun, _ error) {
	if q.err != nil {
		return nil, q.err
	}
	for _, x := range in {
		r := q.live(x.Finding)
		joined := r != nil
		if joined {
			q.mu.Lock()
			if !slices.Contains(r.people, person) {
				r.people = append(r.people, person)
			}
			q.mu.Unlock()
		} else {
			row, err := aitriagedom.NewTriageResult(tenant, x.Finding, aitriagedom.TriageTypeManual, &person)
			if err != nil {
				return nil, err
			}
			_ = q.store.Create(ctx, row)
			r = q.add(row, x.Lane, person)
		}
		out = append(out, aitriagedom.QueuedRun{Finding: x.Finding, Run: r.Run, Joined: joined})
	}
	return out, nil
}

func (q *memQueue) AskAutomatic(ctx context.Context, tenant, finding shared.ID, _ string, delay time.Duration, responsible shared.ID, cause string) (shared.ID, error) {
	if r := q.live(finding); r != nil {
		return r.Run, nil
	}
	if q.limit && !responsible.IsZero() {
		return shared.ID{}, aitriagedom.ErrAutomationLimit
	}
	if q.full(aitriagedom.MarkedFinding{Tenant: tenant, Finding: finding, Responsible: responsible, Cause: cause}) {
		return shared.ID{}, nil
	}
	row, err := aitriagedom.NewTriageResult(tenant, finding, aitriagedom.TriageTypeAuto, nil)
	if err != nil {
		return shared.ID{}, err
	}
	_ = q.store.Create(ctx, row)
	r := q.add(row, aitriagedom.LaneAutomatic)
	q.mu.Lock()
	r.due, r.Responsible, r.Cause = time.Now().Add(delay), responsible, cause
	q.mu.Unlock()
	return r.Run, q.Unmark(ctx, tenant, finding)
}

// full keeps a mark for the finding when automatic runs have no room.
func (q *memQueue) full(m aitriagedom.MarkedFinding) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.room == 0 || len(q.runs) < q.room {
		return false
	}
	if !slices.Contains(q.marks, m) {
		q.marks = append(q.marks, m)
	}
	return true
}

func (q *memQueue) Marked(context.Context, int) ([]aitriagedom.MarkedFinding, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.marks), nil
}

func (q *memQueue) Unmark(_ context.Context, _, finding shared.ID) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.marks = slices.DeleteFunc(q.marks, func(m aitriagedom.MarkedFinding) bool { return m.Finding == finding })
	return nil
}

func (q *memQueue) Withdraw(_ context.Context, _, person, finding shared.ID) error {
	r := q.live(finding)
	if r == nil || !slices.Contains(r.people, person) {
		return shared.ErrNotFound
	}
	if r.row.Status() == aitriagedom.TriageStatusProcessing {
		return aitriagedom.ErrRunStarted
	}
	if r.people = slices.DeleteFunc(r.people, func(p shared.ID) bool { return p == person }); len(r.people) == 0 {
		return r.row.MarkFailed(FailCanceled)
	}
	return nil
}

func (q *memQueue) WithdrawAll(context.Context, shared.ID, shared.ID) (int, error) { return 0, nil }

func (q *memQueue) Cancel(_ context.Context, _, finding shared.ID) error {
	r := q.live(finding)
	if r == nil {
		return shared.ErrNotFound
	}
	return r.row.MarkFailed(FailCanceled)
}

func (q *memQueue) Place(_ context.Context, _, finding shared.ID, _ int) (p aitriagedom.Place, _ error) {
	for _, r := range q.runs {
		if r.Finding == finding {
			break
		}
		p.Ahead++
	}
	p.Others = q.others
	return p, nil
}

func (q *memQueue) State(ctx context.Context, tenant, person, finding shared.ID) (*aitriagedom.RunState, error) {
	r := q.live(finding)
	if r == nil {
		return nil, shared.ErrNotFound
	}
	s := &aitriagedom.RunState{Run: r.Run, Connection: "c", Running: r.row.Status() == aitriagedom.TriageStatusProcessing,
		Mine: slices.Contains(r.people, person), Typical: 20 * time.Second}
	if at, _ := q.PausedSince(ctx, aitriagedom.PauseOrg(tenant)); at != nil {
		s.Reason = aitriagedom.WaitPaused
	}
	return s, nil
}

func (q *memQueue) SetPaused(_ context.Context, scope string, _, _ shared.ID, on bool) (bool, error) {
	_, was := q.paused[scope]
	if on {
		q.paused = map[string]time.Time{scope: time.Now()}
	} else {
		delete(q.paused, scope)
	}
	return was != on, nil
}

func (q *memQueue) PausedSince(_ context.Context, scopes ...string) (*time.Time, error) {
	for _, s := range scopes {
		if at, ok := q.paused[s]; ok {
			return &at, nil
		}
	}
	return nil, nil
}

func (q *memQueue) Figures(context.Context, string, shared.ID) (*aitriagedom.QueueFigures, error) {
	return &aitriagedom.QueueFigures{Marked: len(q.marks)}, nil
}

// people who lost their right to the finding, or cannot be asked about.
type fakeRights struct {
	mu   sync.Mutex
	gone map[shared.ID]bool
	// noAI are the people who are not on the list of who can use AI.
	noAI map[shared.ID]bool
	err  error
}

func (f *fakeRights) UsesAI(_ context.Context, _, p shared.ID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.noAI[p], f.err
}

func (f *fakeRights) giveAI(p shared.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.noAI, p)
}

func (f *fakeRights) MayTriage(_ context.Context, _, p, _ shared.ID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.gone[p], f.err
}

type workerRig struct {
	*egressHarness
	t      *testing.T
	q      *memQueue
	rights *fakeRights
	model  *smallModel
	store  llm.PlaceStore
}

func newWorkerRig(t *testing.T, model *smallModel) *workerRig {
	h := newEgressHarness(t)
	h.triage.shared = &h.queue.mu
	return &workerRig{egressHarness: h, t: t, q: h.queue,
		rights: &fakeRights{gone: map[shared.ID]bool{}}, model: model, store: llm.NewMemoryPlaces()}
}

// replica starts a worker with its own service, on the same rows, queue and
// places.
func (r *workerRig) replica(ctx context.Context) *QueueWorker {
	svc := *r.svc
	svc.llmFactory = fakeFactory{p: llm.WithPlaces(r.model, r.store, "c", int(r.model.size))}
	svc.SetRequesterRights(r.rights)
	w := NewQueueWorker(&svc, r.q, logger.NewNop())
	w.Start(ctx)
	return w
}

func (r *workerRig) press(lane aitriagedom.Lane, people ...shared.ID) *memRun {
	return r.q.add(r.pendingRow(r.t, r.finding(r.t, vulnerability.FindingSourceDAST, nil)), lane, people...)
}

func (r *workerRig) settled() bool {
	r.q.mu.Lock()
	defer r.q.mu.Unlock()
	return !slices.ContainsFunc(r.q.runs, func(x *memRun) bool {
		return x.row.Status() == aitriagedom.TriageStatusPending || x.row.Status() == aitriagedom.TriageStatusProcessing
	})
}

func (r *workerRig) until(limit time.Duration, done func() bool) {
	r.t.Helper()
	for begin := time.Now(); !done(); time.Sleep(time.Second) {
		if time.Since(begin) > limit {
			r.t.Fatalf("not done after %s", limit)
		}
	}
}

// 30 people press within 2 minutes; the model answers two at once, 20 seconds
// each; two replicas work. 30 answers, 30 calls, never more than two at once,
// and nobody waits longer than about 3 minutes.
func TestQueueWorker_ThirtyPeople(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 2, takes: 20 * time.Second})
		a, b := r.replica(t.Context()), r.replica(t.Context())
		began := time.Now()
		for range 30 {
			r.press(aitriagedom.LanePress, shared.NewID())
			a.Wake()
			b.Wake()
			time.Sleep(4 * time.Second)
		}
		r.until(10*time.Minute, r.settled)
		var longest time.Duration
		for _, x := range r.q.runs {
			require.Equal(t, aitriagedom.TriageStatusCompleted, x.row.Status(), x.row.ErrorMessage())
			longest = max(longest, x.row.CompletedAt().Sub(x.asked))
		}
		t.Logf("all after %s, longest wait %s", time.Since(began), longest)
		require.LessOrEqual(t, longest, 3*time.Minute+30*time.Second)
		require.EqualValues(t, 30, r.model.calls.Load())
		require.EqualValues(t, 2, r.model.most.Load())
		a.Stop()
		b.Stop()
	})
}

// settingsOf gives some organizations a model of their own.
type settingsOf struct {
	*fakeAISettings
	own map[shared.ID]bool
}

func (s settingsOf) Get(ctx context.Context, t shared.ID, d tenant.AISettings) (tenant.AISettings, error) {
	out, err := s.fakeAISettings.Get(ctx, t, d)
	if s.own[t] {
		out.Mode = tenant.AIModeBYOK
	}
	return out, err
}

// An organization that moved to a model of its own while its runs wait does not
// decide about the places of the connection the others still use.
func TestQueueWorker_AnOrganizationThatMoved(t *testing.T) {
	h := newEgressHarness(t)
	moved, stays := shared.NewID(), shared.NewID()
	h.svc.SetAISettingsRepository(settingsOf{h.ai, map[shared.ID]bool{moved: true}})
	w := NewQueueWorker(h.svc, h.queue, logger.NewNop())
	got, ok := w.onConnection(t.Context(), aitriagedom.QueuedConnection{Connection: "platform", Tenants: []shared.ID{moved, stays}})
	require.True(t, ok)
	require.Equal(t, stays, got)
	_, ok = w.onConnection(t.Context(), aitriagedom.QueuedConnection{Connection: "platform", Tenants: []shared.ID{moved}})
	require.False(t, ok)
}

// Rights are those of the moment before the call. Who lost them is off the
// run; with nobody left nothing is sent; automatic runs need nobody.
func TestQueueWorker_RightsRightBeforeTheCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 2, takes: time.Second})
		a, b := shared.NewID(), shared.NewID()
		alone, joined, auto := r.press(aitriagedom.LanePress, b), r.press(aitriagedom.LanePress, b, a), r.press(aitriagedom.LaneAutomatic)
		r.rights.gone[b] = true
		w := r.replica(t.Context())
		r.until(time.Minute, r.settled)
		require.Equal(t, FailRequesterGone, alone.row.ErrorMessage())
		require.Equal(t, aitriagedom.TriageStatusCompleted, joined.row.Status())
		require.Equal(t, []shared.ID{a}, joined.people)
		require.Equal(t, aitriagedom.TriageStatusCompleted, auto.row.Status())
		require.EqualValues(t, 2, r.model.calls.Load())
		w.Stop()
	})
}

// A run nobody of its people may use AI for is kept: nothing is sent, it says why
// it waits, longer than a day too, and goes on once when one of them gets AI.
func TestQueueWorker_WaitsForAIAccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 2, takes: time.Second})
		a, b := shared.NewID(), shared.NewID()
		held, joined := r.press(aitriagedom.LanePress, b), r.press(aitriagedom.LanePress, b, a)
		r.rights.noAI = map[shared.ID]bool{b: true}
		w := r.replica(t.Context())
		time.Sleep(25 * time.Hour)
		synctest.Wait()
		require.Equal(t, aitriagedom.TriageStatusPending, held.row.Status())
		require.Equal(t, aitriagedom.WaitNoAIAccess, held.reasons[len(held.reasons)-1])
		require.Equal(t, []shared.ID{b}, held.people, "they still ask for it")
		require.Equal(t, aitriagedom.TriageStatusCompleted, joined.row.Status(), "one of two can use AI")
		require.EqualValues(t, 1, r.model.calls.Load())
		r.rights.giveAI(b)
		require.NoError(t, r.q.WakeHeld(t.Context(), held.Tenant, aitriagedom.WaitNoAIAccess))
		r.until(time.Minute, r.settled)
		require.Equal(t, aitriagedom.TriageStatusCompleted, held.row.Status())
		require.EqualValues(t, 2, r.model.calls.Load())
		w.Stop()
	})
}

// A run nobody asked for counts by the person behind it: the owner of the
// automation, or whoever turned automatic triage on. Without AI for that person
// nothing is sent; another administrator who takes automatic triage over frees it.
func TestQueueWorker_AutomaticWorkCountsByItsPerson(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 2, takes: time.Second})
		owner, first, second := shared.NewID(), shared.NewID(), shared.NewID()
		r.rights.noAI = map[shared.ID]bool{owner: true, first: true}
		automation, automatic := r.press(aitriagedom.LaneAutomatic), r.press(aitriagedom.LaneAutomatic)
		automation.Responsible = owner
		r.ai.s.SetOptIn(true, first.String(), time.Now())
		w := r.replica(t.Context())
		time.Sleep(25 * time.Hour)
		synctest.Wait()
		for _, x := range []*memRun{automation, automatic} {
			require.Equal(t, aitriagedom.TriageStatusPending, x.row.Status())
			require.Equal(t, aitriagedom.WaitNoAIAccess, x.reasons[len(x.reasons)-1])
		}
		require.EqualValues(t, 0, r.model.calls.Load())
		r.ai.mu.Lock()
		r.ai.s.AutoTriageBy = second.String()
		r.ai.mu.Unlock()
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		require.Equal(t, aitriagedom.TriageStatusCompleted, automatic.row.Status())
		require.Equal(t, aitriagedom.TriageStatusPending, automation.row.Status(), "it is not automatic triage")
		r.rights.giveAI(owner)
		r.until(2*time.Hour, r.settled)
		require.EqualValues(t, 2, r.model.calls.Load())
		w.Stop()
	})
}

// The owner of an automation has to pass both: the rights on the finding, and the
// list of who can use AI. Without the rights the run ends, with or without AI; a
// person who also waits for it keeps it, and it counts by them.
func TestQueueWorker_AutomationOwnerWithoutRights(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 2, takes: time.Second})
		owner, noAI, withAI := shared.NewID(), shared.NewID(), shared.NewID()
		r.rights.gone = map[shared.ID]bool{owner: true}
		r.rights.noAI = map[shared.ID]bool{noAI: true}
		alone, waitedFor := r.press(aitriagedom.LaneAutomatic), r.press(aitriagedom.LaneAutomatic, noAI)
		taken := r.press(aitriagedom.LaneAutomatic, withAI)
		alone.Responsible, waitedFor.Responsible, taken.Responsible = owner, owner, owner
		w := r.replica(t.Context())
		time.Sleep(time.Minute)
		synctest.Wait()
		require.Equal(t, FailRequesterGone, alone.row.ErrorMessage())
		require.Equal(t, aitriagedom.TriageStatusPending, waitedFor.row.Status())
		require.Equal(t, aitriagedom.WaitNoAIAccess, waitedFor.reasons[len(waitedFor.reasons)-1])
		require.Equal(t, aitriagedom.TriageStatusCompleted, taken.row.Status(), "a person who can use AI asks too")
		require.EqualValues(t, 1, r.model.calls.Load(), "the owner's AI does not stand in for their rights")
		w.Stop()
	})
}

// Rights lost while the model answers: a request is filed only when one of the
// people who asked still has them.
func TestQueueWorker_RightsWhenTheResultIsUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		leaves   int
		during   int64 // the call to the model, from 0
		filed    int
		notFiled string
		calls    int64
	}{
		"one of two":                       {leaves: 1, filed: 1, calls: 3},
		"both":                             {leaves: 2, notFiled: aitriagedom.NotFiledRights, calls: 1},
		"both, during the second question": {leaves: 2, during: 1, notFiled: aitriagedom.NotFiledRights, calls: 2},
		"both, during the third question":  {leaves: 2, during: 2, notFiled: aitriagedom.NotFiledRights, calls: 3},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				people := []shared.ID{shared.NewID(), shared.NewID()}
				model := &smallModel{size: 1, takes: time.Second, says: fpTriageAs(vulnerability.SeverityMedium), ground: says("likely_false_positive", notThere)}
				r := newWorkerRig(t, model)
				model.fail = func(call int64) error {
					if call != tc.during {
						return nil
					}
					r.rights.mu.Lock()
					defer r.rights.mu.Unlock()
					for _, p := range people[:tc.leaves] {
						r.rights.gone[p] = true
					}
					return nil
				}
				proposer := &countingProposer{}
				r.svc.SetFalsePositiveProposer(proposer)
				r.svc.SetCheckQuestions(nil, webEvidence(true))
				set := autoApply()
				set.Ceiling = "restricted"
				r.svc.SetUseCases(fakeUseCases{set: set})
				f, err := vulnerability.NewFinding(r.tenantID, shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityMedium, "msg")
				require.NoError(t, err)
				f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0) // the evidence of the verdict
				r.findings[f.ID()] = f
				run := r.q.add(r.pendingRow(t, f), aitriagedom.LanePress, people...)
				w := r.replica(t.Context())
				r.until(time.Minute, r.settled)
				w.Stop()
				require.Equal(t, aitriagedom.TriageStatusCompleted, run.row.Status())
				require.Equal(t, tc.filed, proposer.n)
				require.Equal(t, tc.notFiled, run.row.NotFiled())
				require.Equal(t, tc.calls, model.calls.Load())
			})
		})
	}
}

// Rights that cannot be read let nothing through, and lose nothing.
func TestQueueWorker_RightsNotReadable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 2, takes: time.Second})
		run := r.press(aitriagedom.LanePress, shared.NewID())
		r.rights.err = errors.New("database away")
		w := r.replica(t.Context())
		time.Sleep(5*time.Minute + time.Second) // between two attempts
		synctest.Wait()
		require.Zero(t, r.model.calls.Load())
		require.Equal(t, aitriagedom.TriageStatusPending, run.row.Status())
		r.rights.mu.Lock()
		r.rights.err = nil
		r.rights.mu.Unlock()
		r.until(2*time.Minute, r.settled)
		require.Equal(t, aitriagedom.TriageStatusCompleted, run.row.Status())
		w.Stop()
	})
}

// The provider is away for 10 minutes: nothing fails, few calls are made, then
// everybody gets an answer.
func TestQueueWorker_ProviderAwayThenBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		r := newWorkerRig(t, &smallModel{size: 5, takes: time.Second, fail: func(int64) error {
			if time.Since(began) < 10*time.Minute {
				return llm.ErrUnavailable
			}
			return nil
		}})
		for range 20 {
			r.press(aitriagedom.LanePress, shared.NewID())
		}
		w := r.replica(t.Context())
		time.Sleep(9 * time.Minute)
		require.Less(t, r.model.calls.Load(), int64(30))
		r.until(20*time.Minute, r.settled)
		for _, x := range r.q.runs {
			require.Equal(t, aitriagedom.TriageStatusCompleted, x.row.Status(), x.row.ErrorMessage())
			require.Zero(t, x.Failed)
		}
		w.Stop()
	})
}

// The platform's model changes more often than a run has tries, each time right
// before the call: the run is prepared again and ends with an answer.
func TestQueueWorker_TheModelChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second})
		r.model.fail = func(call int64) error {
			if call <= aitriagedom.MaxClaims+2 {
				return llm.ErrConnectionChanged
			}
			return nil
		}
		run := r.press(aitriagedom.LanePress, shared.NewID())
		w := r.replica(t.Context())
		r.until(time.Minute, r.settled)
		w.Stop()
		require.Equal(t, aitriagedom.TriageStatusCompleted, run.row.Status(), run.row.ErrorMessage())
		require.Zero(t, run.Failed)
	})
}

// A finding that breaks the call every time ends after its tries; the runs
// behind it are answered meanwhile.
func TestQueueWorker_OneBadFindingHoldsNobodyUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second})
		bad := r.press(aitriagedom.LanePress, shared.NewID())
		r.model.fail = func(int64) error {
			r.q.mu.Lock()
			defer r.q.mu.Unlock()
			if bad.row.Status() == aitriagedom.TriageStatusProcessing {
				return errors.New("server error: status 500")
			}
			return nil
		}
		for range 5 {
			r.press(aitriagedom.LanePress, shared.NewID())
		}
		w := r.replica(t.Context())
		r.until(10*time.Minute, r.settled)
		require.Equal(t, FailUnavailable, bad.row.ErrorMessage())
		require.EqualValues(t, 5+aitriagedom.MaxClaims, r.model.calls.Load())
		w.Stop()
	})
}

// A model that never answers does not hold a run for ever, although its worker
// lives and renews the claim. Like any call that timed out it is tried once more.
func TestQueueWorker_AModelThatNeverAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, hangs: true})
		x := r.press(aitriagedom.LanePress, shared.NewID())
		w := r.replica(t.Context())
		r.until(aitriagedom.MaxClaims*(aitriagedom.MaxClaimTime+2*time.Minute), r.settled)
		require.Equal(t, aitriagedom.TriageStatusFailed, x.row.Status())
		require.Equal(t, FailTimeout, x.row.ErrorMessage())
		require.EqualValues(t, 1+maxTimeoutRetries, r.model.calls.Load())
		w.Stop()
	})
}

// A finding whose call is refused for overload each time is tried again behind
// the others, or it would hold up everything else its person asked for, for a day.
// It loses no try: the provider said that it has too much to do.
func TestQueueWorker_ARefusedCallLetsOthersGoFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second})
		person := shared.NewID()
		bad := r.press(aitriagedom.LaneChosen, person)
		r.model.fail = func(int64) error {
			r.q.mu.Lock()
			defer r.q.mu.Unlock()
			if bad.row.Status() == aitriagedom.TriageStatusProcessing {
				return llm.ErrRateLimited
			}
			return nil
		}
		others := make([]*memRun, 0, 20) // more than run at the same time
		for range cap(others) {
			others = append(others, r.press(aitriagedom.LaneChosen, person))
		}
		w := r.replica(t.Context())
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		r.q.mu.Lock()
		for i, x := range others {
			assert.Equal(t, aitriagedom.TriageStatusCompleted, x.row.Status(), "request %d behind it", i)
		}
		assert.Equal(t, aitriagedom.TriageStatusPending, bad.row.Status())
		assert.Zero(t, bad.Failed)
		r.q.mu.Unlock()
		w.Stop()
	})
}

// Findings the provider fails on each time, while it answers the others: each ends
// with its reason after four calls, the first of which can be an outage and costs
// no try, and the rest is hardly later for it.
func TestQueueWorker_FindingsTheProviderFailsOnEnd(t *testing.T) {
	const all, breaks = 500, "this one breaks the server"
	took := map[int]time.Duration{}
	for _, bad := range []int{0, 1, 10} {
		t.Run(strconv.Itoa(bad), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newWorkerRig(t, &smallModel{size: 5, takes: 5 * time.Second, breaksOn: breaks})
				var failing []*memRun
				began := time.Now()
				for i := range all {
					x := r.press(aitriagedom.LanePress, shared.NewID())
					if bad > 0 && i%(all/bad) == 0 {
						r.findings[x.Finding].SetTitle(breaks)
						failing = append(failing, x)
					}
				}
				w := r.replica(t.Context())
				r.until(2*time.Hour, r.settled)
				took[bad] = time.Since(began)
				t.Logf("%d of %d fail each time: all ended after %s, %d calls", bad, all, took[bad], r.model.calls.Load())
				require.Len(t, failing, bad)
				for _, x := range r.q.runs {
					if slices.Contains(failing, x) {
						require.Equal(t, FailUnavailable, x.row.ErrorMessage())
						continue
					}
					require.Equal(t, aitriagedom.TriageStatusCompleted, x.row.Status(), x.row.ErrorMessage())
				}
				require.LessOrEqual(t, r.model.calls.Load(), int64(all+aitriagedom.MaxClaims*bad))
				w.Stop()
			})
		})
	}
	require.Less(t, took[10], 2*took[0])
}

// After half an hour without the provider nobody waits much longer than the
// connection does, however many wait and however often their own calls failed.
func TestQueueWorker_AnsweredSoonAfterAnOutage(t *testing.T) {
	const outage = 30 * time.Minute
	for _, waiting := range []int{1, 3, 50} {
		t.Run(strconv.Itoa(waiting), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				began := time.Now()
				r := newWorkerRig(t, &smallModel{size: 5, takes: time.Second, fail: func(int64) error {
					if time.Since(began) < outage {
						return llm.ErrUnavailable
					}
					return nil
				}})
				for range waiting {
					r.press(aitriagedom.LanePress, shared.NewID())
				}
				w := r.replica(t.Context())
				r.until(outage+llm.HoldMax+behindOthersMax+time.Minute, r.settled)
				t.Logf("%d waiting: all answered %s after the provider was back, %d calls", waiting, time.Since(began)-outage, r.model.calls.Load())
				for _, x := range r.q.runs {
					require.Equal(t, aitriagedom.TriageStatusCompleted, x.row.Status(), x.row.ErrorMessage())
					require.Zero(t, x.Failed)
				}
				w.Stop()
			})
		})
	}
}

// A replica that stops gives its runs back, and another one does them.
func TestQueueWorker_AReplicaStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 2, takes: 20 * time.Second})
		for range 6 {
			r.press(aitriagedom.LanePress, shared.NewID())
		}
		first := r.replica(t.Context())
		time.Sleep(30 * time.Second)
		first.Stop()
		second := r.replica(t.Context())
		r.until(10*time.Minute, r.settled)
		for _, x := range r.q.runs {
			require.Equal(t, aitriagedom.TriageStatusCompleted, x.row.Status(), x.row.ErrorMessage())
		}
		second.Stop()
	})
}

// A question of an AI check answers and starts nothing: no request for a false
// positive, no workflow. The same answer to a press files one.
func TestQueueWorker_ACheckChangesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		lane aitriagedom.Lane
		does int
	}{
		"a press":            {aitriagedom.LanePress, 1},
		"a check's question": {aitriagedom.LaneCheck, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second, says: fpTriageAs(vulnerability.SeverityMedium), ground: says("likely_false_positive", notThere)})
				proposer, workflows := &countingProposer{}, &countingDispatcher{}
				r.svc.SetFalsePositiveProposer(proposer)
				r.svc.SetWorkflowDispatcher(workflows)
				set := autoApply()
				set.Ceiling = "restricted"
				r.svc.SetUseCases(fakeUseCases{set: set})
				r.svc.SetCheckQuestions(&keptVerdicts{all: map[shared.ID]aicheck.Kept{}}, webEvidence(true))
				f, err := vulnerability.NewFinding(r.tenantID, shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityMedium, "msg")
				require.NoError(t, err)
				f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0) // the evidence of the verdict
				r.findings[f.ID()] = f
				run := r.q.add(r.pendingRow(t, f), tc.lane, shared.NewID())
				w := r.replica(t.Context())
				r.until(time.Minute, r.settled)
				w.Stop()
				require.Equal(t, aitriagedom.TriageStatusCompleted, run.row.Status())
				require.Equal(t, tc.does, proposer.n)
				require.Equal(t, tc.does, workflows.completed)
			})
		})
	}
}
