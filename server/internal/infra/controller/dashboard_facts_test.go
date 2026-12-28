package controller

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/dashboardfact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeFactQueue struct {
	mu      sync.Mutex
	tenants []shared.ID
	left    map[shared.ID]int // queue rows per tenant
	served  []shared.ID
	fail    shared.ID
}

func (f *fakeFactQueue) TenantsWithDirtyForPlatform(context.Context, int) ([]shared.ID, error) {
	return f.tenants, nil
}

func (f *fakeFactQueue) ProcessDirty(_ context.Context, tid shared.ID, c dashboardfact.DirtyClaim, _ time.Duration) (dashboardfact.DirtyBatch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.served = append(f.served, tid)
	if tid == f.fail {
		return dashboardfact.DirtyBatch{}, errors.New("boom")
	}
	n := min(f.left[tid], c.Limit)
	f.left[tid] -= n
	b := dashboardfact.DirtyBatch{Claimed: n, Assets: n, Recomputed: n}
	if n > 0 {
		b.OldestMarkedAt = time.Now().Add(-time.Minute)
	}
	return b, nil
}

func (f *fakeFactQueue) ParkDirty(context.Context, shared.ID, shared.ID, string) (dashboardfact.ParkedAsset, bool, error) {
	return dashboardfact.ParkedAsset{}, false, nil
}

func (f *fakeFactQueue) OldestDirtyAsset(context.Context, shared.ID, dashboardfact.DirtyClaim) (shared.ID, bool, error) {
	return shared.ID{}, false, nil
}

func (f *fakeFactQueue) QueueStatsForPlatform(context.Context) (dashboardfact.QueueStats, error) {
	total := 0
	for _, n := range f.left {
		total += n
	}
	return dashboardfact.QueueStats{Depth: total}, nil
}

func sortedIDs(n int) []shared.ID {
	ids := []shared.ID{
		shared.MustIDFromString("00000000-0000-0000-0000-00000000000a"),
		shared.MustIDFromString("00000000-0000-0000-0000-00000000000b"),
		shared.MustIDFromString("00000000-0000-0000-0000-00000000000c"),
	}
	return ids[:n]
}

func TestDashboardFactsController_DrainsEveryTenantAndSurvivesFailures(t *testing.T) {
	ids := sortedIDs(3)
	q := &fakeFactQueue{tenants: ids, left: map[shared.ID]int{ids[0]: 1200, ids[2]: 3}, fail: ids[1]}
	c := NewDashboardFactsController(q, nil)
	n, err := c.Reconcile(context.Background())
	if err == nil {
		t.Fatal("a failing tenant must surface as the tick's error")
	}
	if n != 1203 || q.left[ids[0]] != 0 || q.left[ids[2]] != 0 {
		t.Fatalf("processed %d, left %v", n, q.left)
	}
	if got := testutil.ToFloat64(metrics.DashboardFactQueueDepth); got != 0 {
		t.Fatalf("queue depth gauge %v", got)
	}
}

// A tenant that uses its whole slice does not keep the next tick: the next
// tick starts after it.
func TestDashboardFactsController_RoundRobin(t *testing.T) {
	ids := sortedIDs(3)
	q := &fakeFactQueue{tenants: ids, left: map[shared.ID]int{ids[0]: 1 << 30, ids[1]: 1 << 30, ids[2]: 1 << 30}}
	c := NewDashboardFactsController(q, nil)
	clock := time.Unix(0, 0)
	c.now = func() time.Time { clock = clock.Add(time.Second); return clock }
	c.lanes, c.budget, c.slice = 1, 4*time.Second, 2*time.Second

	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := q.served[0]
	q.served = nil
	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.served[0] == first {
		t.Fatalf("second tick started with the same tenant %s", first)
	}
	if got := rotateAfter(ids, ids[2]); got[0] != ids[0] || len(got) != 3 {
		t.Fatalf("rotate after the last id: %v", got)
	}
	if got := rotateAfter(ids, ids[0]); got[0] != ids[1] || got[2] != ids[0] {
		t.Fatalf("rotate after the first id: %v", got)
	}
}

// turnQueue is a queue whose claims each take a second of a shared clock.
type turnQueue struct {
	fakeFactQueue
	clock  time.Time
	perSec int
}

func (q *turnQueue) now() time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.clock
}

func (q *turnQueue) ProcessDirty(_ context.Context, tid shared.ID, _ dashboardfact.DirtyClaim, _ time.Duration) (dashboardfact.DirtyBatch, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.clock = q.clock.Add(time.Second)
	q.served = append(q.served, tid)
	n := min(q.left[tid], q.perSec)
	q.left[tid] -= n
	return dashboardfact.DirtyBatch{Claimed: n, More: q.left[tid] > 0}, nil
}

// A tenant that waits alone gets the whole tick; while others wait it gets a
// slice, and what they leave of the tick is used.
func TestDashboardFactsController_OneTenantUsesWhatOthersLeave(t *testing.T) {
	ids := sortedIDs(3)
	run := func(left map[shared.ID]int, tenants ...shared.ID) []shared.ID {
		q := &turnQueue{fakeFactQueue: fakeFactQueue{tenants: tenants, left: left}, clock: time.Unix(0, 0), perSec: 1}
		c := NewDashboardFactsController(q, nil)
		c.now, c.lanes = q.now, 1
		if _, err := c.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		return q.served
	}
	if got := run(map[shared.ID]int{ids[0]: 1000}, ids[0]); len(got) < 24 {
		t.Errorf("a tenant alone got %d seconds of a tick of %s", len(got), dashboardFactsBudget)
	}
	got := run(map[shared.ID]int{ids[0]: 1000, ids[1]: 1000, ids[2]: 2}, ids...)
	if first := slices.Index(got, ids[1]); first != 5 {
		t.Errorf("the second tenant waited %d seconds, want 5", first)
	}
	if n := len(got); n < 24 {
		t.Errorf("%d of %s seconds used while two tenants still wait", n, dashboardFactsBudget)
	}
}

// laneQueue holds every claim until all lanes are at work.
type laneQueue struct {
	fakeFactQueue
	all  sync.WaitGroup
	seen map[dashboardfact.DirtyClaim]int
}

func (q *laneQueue) ProcessDirty(ctx context.Context, _ shared.ID, c dashboardfact.DirtyClaim, _ time.Duration) (dashboardfact.DirtyBatch, error) {
	q.mu.Lock()
	q.seen[c]++
	q.mu.Unlock()
	q.all.Done()
	done := make(chan struct{})
	go func() { q.all.Wait(); close(done) }()
	select {
	case <-done:
		return dashboardfact.DirtyBatch{}, nil
	case <-ctx.Done():
		return dashboardfact.DirtyBatch{}, ctx.Err()
	}
}

// Four assets of a tenant are recomputed at once, each lane once.
func TestDashboardFactsController_LanesWorkAtOnce(t *testing.T) {
	q := &laneQueue{fakeFactQueue: fakeFactQueue{tenants: sortedIDs(1)}, seen: map[dashboardfact.DirtyClaim]int{}}
	q.all.Add(dashboardFactsLanes)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := NewDashboardFactsController(q, nil).Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if len(q.seen) != 4 {
		t.Fatalf("claims %v, want one of each of 4 lanes", q.seen)
	}
}

type fakeFactRuns struct {
	pending  []dashboardfact.PendingRun
	steps    map[shared.ID][]dashboardfact.RunStep
	started  []dashboardfact.RunKind
	aged     []shared.ID
	maintain int
}

func (f *fakeFactRuns) PendingRunsForPlatform(context.Context, time.Duration, int) ([]dashboardfact.PendingRun, error) {
	return f.pending, nil
}

func (f *fakeFactRuns) StartRun(_ context.Context, _ shared.ID, k dashboardfact.RunKind) (bool, error) {
	f.started = append(f.started, k)
	return true, nil
}

func (f *fakeFactRuns) RunStep(_ context.Context, tid shared.ID, _ int) (dashboardfact.RunStep, error) {
	s := f.steps[tid][0]
	f.steps[tid] = f.steps[tid][1:]
	return s, nil
}

func (f *fakeFactRuns) AgedMarkingDueForPlatform(context.Context, time.Duration, int) ([]dashboardfact.AgedMarkingDue, error) {
	return []dashboardfact.AgedMarkingDue{{TenantID: sortedIDs(1)[0], Since: time.Now().Add(-25 * time.Hour)}}, nil
}

func (f *fakeFactRuns) MarkAgedAssets(_ context.Context, tid shared.ID, _, _ time.Time) (int, error) {
	f.aged = append(f.aged, tid)
	return 0, nil
}

func (f *fakeFactRuns) MaintainPartitionsForPlatform(context.Context) (int, int, int, error) {
	f.maintain++
	return 0, 0, 0, nil
}

func (f *fakeFactRuns) ParkedDueForPlatform(context.Context, int) ([]dashboardfact.ParkedAsset, error) {
	return nil, nil
}

func (f *fakeFactRuns) ProcessParked(context.Context, shared.ID, shared.ID, time.Duration) (int, error) {
	return 0, nil
}

func (f *fakeFactRuns) ParkDirty(context.Context, shared.ID, shared.ID, string) (dashboardfact.ParkedAsset, bool, error) {
	return dashboardfact.ParkedAsset{}, false, nil
}

// Drift found by a first build is not counted; drift found by a nightly run
// is; a run in progress is resumed, not restarted; partitions are kept once
// a day.
func TestDashboardFactReconcileController_RunsAndDrift(t *testing.T) {
	ids := sortedIDs(2)
	f := &fakeFactRuns{
		pending: []dashboardfact.PendingRun{
			{TenantID: ids[0], Kind: dashboardfact.RunInitial},
			{TenantID: ids[1], Kind: dashboardfact.RunNightly, InProgress: true},
		},
		steps: map[shared.ID][]dashboardfact.RunStep{
			ids[0]: {{Kind: dashboardfact.RunInitial, Drift: 50}, {Kind: dashboardfact.RunInitial, Drift: 7, Done: true}},
			ids[1]: {{Kind: dashboardfact.RunNightly, Drift: 2, Done: true}},
		},
	}
	initialBefore := testutil.ToFloat64(metrics.DashboardFactDriftRowsTotal.WithLabelValues("initial"))
	nightlyBefore := testutil.ToFloat64(metrics.DashboardFactDriftRowsTotal.WithLabelValues("nightly"))
	c := NewDashboardFactReconcileController(f, nil)
	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.started) != 1 || f.started[0] != dashboardfact.RunInitial {
		t.Fatalf("started %v, want only the initial run (the nightly one resumes)", f.started)
	}
	if got := testutil.ToFloat64(metrics.DashboardFactDriftRowsTotal.WithLabelValues("initial")) - initialBefore; got != 0 {
		t.Fatalf("a first build counted %v drift rows", got)
	}
	if got := testutil.ToFloat64(metrics.DashboardFactDriftRowsTotal.WithLabelValues("nightly")) - nightlyBefore; got != 2 {
		t.Fatalf("nightly drift counted %v, want 2", got)
	}
	if len(f.aged) != 1 || f.maintain != 1 {
		t.Fatalf("aged %v, maintain %d", f.aged, f.maintain)
	}
	f.pending = nil
	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.maintain != 1 {
		t.Fatalf("partitions kept %d times in one day", f.maintain)
	}
}

// slowQueue is a tenant queue of assets (one mark each) where a claim that
// includes a slow asset stops at its bound, like the database does.
type slowQueue struct {
	tenant shared.ID
	marks  []shared.ID
	slow   map[shared.ID]bool
	parked map[shared.ID]int
	claims []int
	bounds []time.Duration
}

func newSlowQueue(n int, slow ...int) *slowQueue {
	q := &slowQueue{tenant: sortedIDs(1)[0], slow: map[shared.ID]bool{}, parked: map[shared.ID]int{}}
	for i := 0; i < n; i++ {
		q.marks = append(q.marks, shared.NewID())
	}
	for _, i := range slow {
		q.slow[q.marks[i]] = true
	}
	return q
}

func (q *slowQueue) TenantsWithDirtyForPlatform(context.Context, int) ([]shared.ID, error) {
	for _, a := range q.marks {
		if _, p := q.parked[a]; !p {
			return []shared.ID{q.tenant}, nil
		}
	}
	return nil, nil
}

func (q *slowQueue) claimable() []shared.ID {
	var out []shared.ID
	for _, a := range q.marks {
		if _, p := q.parked[a]; !p {
			out = append(out, a)
		}
	}
	return out
}

func (q *slowQueue) ProcessDirty(_ context.Context, _ shared.ID, c dashboardfact.DirtyClaim, bound time.Duration) (dashboardfact.DirtyBatch, error) {
	limit := c.Limit
	q.claims = append(q.claims, limit)
	q.bounds = append(q.bounds, bound)
	batch := q.claimable()
	batch = batch[:min(limit, len(batch))]
	for _, a := range batch {
		if q.slow[a] {
			return dashboardfact.DirtyBatch{}, &dashboardfact.BoundError{Reason: dashboardfact.BoundStatementTimeout}
		}
	}
	done := map[shared.ID]bool{}
	for _, a := range batch {
		done[a] = true
	}
	var rest []shared.ID
	for _, a := range q.marks {
		if !done[a] {
			rest = append(rest, a)
		}
	}
	q.marks = rest
	return dashboardfact.DirtyBatch{Claimed: len(batch), Assets: len(batch)}, nil
}

func (q *slowQueue) ParkDirty(_ context.Context, _ shared.ID, asset shared.ID, _ string) (dashboardfact.ParkedAsset, bool, error) {
	q.parked[asset]++
	return dashboardfact.ParkedAsset{TenantID: q.tenant, AssetID: asset, Attempts: q.parked[asset]}, true, nil
}

func (q *slowQueue) OldestDirtyAsset(context.Context, shared.ID, dashboardfact.DirtyClaim) (shared.ID, bool, error) {
	c := q.claimable()
	if len(c) == 0 {
		return shared.ID{}, false, nil
	}
	return c[0], true, nil
}

func (q *slowQueue) QueueStatsForPlatform(context.Context) (dashboardfact.QueueStats, error) {
	return dashboardfact.QueueStats{Depth: len(q.claimable()), Parked: len(q.parked)}, nil
}

// A batch that cannot finish is never claimed again unchanged: the claim
// shrinks to a quarter until it is one row, that row's asset is parked, and
// the rest of the queue drains in the same tick. Every claim is bounded below
// the tick's own deadline.
func TestDashboardFactsController_ParksTheAssetThatStopsEveryClaim(t *testing.T) {
	q := newSlowQueue(1000, 600)
	c := NewDashboardFactsController(q, nil)
	clock := time.Unix(0, 0)
	c.now = func() time.Time { clock = clock.Add(100 * time.Millisecond); return clock }
	c.lanes = 1

	n, err := c.Reconcile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 999 || len(q.marks) != 1 || q.parked[q.marks[0]] != 1 || !q.slow[q.marks[0]] {
		t.Fatalf("processed %d, left %d, parked %v", n, len(q.marks), q.parked)
	}
	// 500 ok, 500 stops (marks 500..999 hold the slow one), then 125, 31, 7, 1.
	want := []int{500, 500, 125}
	for i, w := range want {
		if q.claims[i] != w {
			t.Fatalf("claims %v, want prefix %v", q.claims, want)
		}
	}
	for _, b := range q.bounds {
		if b > dashboardFactsBatchBound || b < dashboardFactsMinBound {
			t.Fatalf("claim bound %s outside [%s, %s]", b, dashboardFactsMinBound, dashboardFactsBatchBound)
		}
	}
	if got := testutil.ToFloat64(metrics.DashboardFactParkedAssets); got != 1 {
		t.Fatalf("parked gauge %v", got)
	}
	// The claim grew back while the rest drained, and the next tick has
	// nothing to claim: the parked asset is left to the reconcile retry.
	q.claims = nil
	if n, err := c.Reconcile(context.Background()); err != nil || n != 0 || len(q.claims) != 0 {
		t.Fatalf("second tick: n=%d err=%v claims=%v", n, err, q.claims)
	}
}

// A shrunken claim doubles back to the full size after claims that finish.
func TestDashboardFactsController_ClaimGrowsBack(t *testing.T) {
	c := NewDashboardFactsController(newSlowQueue(0), nil)
	l := factLane{sortedIDs(1)[0], 2}
	if err := c.stopped(context.Background(), l, dashboardfact.DirtyClaim{Limit: 500}, dashboardfact.BoundStatementTimeout); err != nil {
		t.Fatal(err)
	}
	if got := c.claimOf(l); got != 125 {
		t.Fatalf("claim after a stop %d, want 125", got)
	}
	c.finished(l, 125)
	c.finished(l, 250)
	if got := c.claimOf(l); got != 500 || len(c.claims) != 0 {
		t.Fatalf("claim after two finished batches %d (%v), want 500", got, c.claims)
	}
	c.claims[l] = 7
	c.forgetClaims(nil)
	if len(c.claims) != 0 {
		t.Fatal("a tenant whose queue emptied keeps its reduced claim")
	}
}

// A claim never starts with less than the minimum bound left before the
// tick's deadline.
func TestDashboardFactsController_NoClaimWithoutTime(t *testing.T) {
	q := newSlowQueue(10)
	c := NewDashboardFactsController(q, nil)
	clock := time.Unix(0, 0)
	c.now = func() time.Time { return clock }
	c.lanes = 1
	if n, _, err := c.drainTenant(context.Background(), q.tenant, clock.Add(time.Minute), clock.Add(dashboardFactsMinBound/2)); err != nil || n != 0 || len(q.claims) != 0 {
		t.Fatalf("n=%d err=%v claims=%v", n, err, q.claims)
	}
}

type parkedRuns struct {
	fakeFactRuns
	due      []dashboardfact.ParkedAsset
	slow     map[shared.ID]bool
	done     []shared.ID
	reparked []shared.ID
}

func (f *parkedRuns) ParkedDueForPlatform(context.Context, int) ([]dashboardfact.ParkedAsset, error) {
	return f.due, nil
}

func (f *parkedRuns) ProcessParked(_ context.Context, _, asset shared.ID, bound time.Duration) (int, error) {
	if bound > dashboardParkedBound {
		return 0, errors.New("bound above the parked bound")
	}
	if f.slow[asset] {
		return 0, &dashboardfact.BoundError{Reason: dashboardfact.BoundStatementTimeout}
	}
	f.done = append(f.done, asset)
	return 1, nil
}

func (f *parkedRuns) ParkDirty(_ context.Context, tid, asset shared.ID, _ string) (dashboardfact.ParkedAsset, bool, error) {
	f.reparked = append(f.reparked, asset)
	return dashboardfact.ParkedAsset{TenantID: tid, AssetID: asset, Attempts: 2}, true, nil
}

// The reconcile controller retries due parked assets on their own; one that
// stops again is parked again (longer delay), the others are processed.
func TestDashboardFactReconcileController_RetriesParked(t *testing.T) {
	tid := sortedIDs(1)[0]
	ok, slow := shared.NewID(), shared.NewID()
	f := &parkedRuns{
		fakeFactRuns: fakeFactRuns{steps: map[shared.ID][]dashboardfact.RunStep{}},
		due:          []dashboardfact.ParkedAsset{{TenantID: tid, AssetID: slow}, {TenantID: tid, AssetID: ok}},
		slow:         map[shared.ID]bool{slow: true},
	}
	c := NewDashboardFactReconcileController(f, nil)
	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.done) != 1 || f.done[0] != ok || len(f.reparked) != 1 || f.reparked[0] != slow {
		t.Fatalf("done %v, reparked %v", f.done, f.reparked)
	}
}
