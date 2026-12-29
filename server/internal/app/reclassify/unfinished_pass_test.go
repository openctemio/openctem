package reclassify

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// pagedRepo serves each asset its findings in pages; before runs ahead of
// every read and may fail it.
type pagedRepo struct {
	fakeFindingRepo
	byAsset map[shared.ID][]*vulnerability.Finding
	reads   []shared.ID // the asset of each first page, in order
	before  func(asset shared.ID, page int) error
}

func (r *pagedRepo) ListOpenByAssetAfter(ctx context.Context, _, assetID, after shared.ID, limit int) ([]*vulnerability.Finding, error) {
	all := r.byAsset[assetID]
	from := 0
	if after.IsZero() {
		r.reads = append(r.reads, assetID)
	} else {
		from = 1 + slices.IndexFunc(all, func(f *vulnerability.Finding) bool { return f.ID() == after })
	}
	if r.before != nil {
		if err := r.before(assetID, 1+from/limit); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return all[from:min(from+limit, len(all))], nil
}

type unfinishedFixture struct {
	r    *Reclassifier
	repo *pagedRepo
	q    *fakeQueue
	sum  *captureSummaries
	at   time.Time
}

func newUnfinishedFixture(t *testing.T) *unfinishedFixture {
	t.Helper()
	fx := &unfinishedFixture{
		repo: &pagedRepo{byAsset: map[shared.ID][]*vulnerability.Finding{}},
		q:    &fakeQueue{},
		sum:  &captureSummaries{},
		at:   time.Now().Add(-time.Hour).Truncate(time.Microsecond),
	}
	fx.r = NewReclassifier(fx.repo, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
	fx.r.SetQueue(fx.q, fakeVersions{v: 7})
	fx.r.SetSummaryPublisher(fx.sum)
	fx.r.perPage = 2
	return fx
}

// queue adds an asset with n open findings stored as P3 (a pass raises them
// to P1), one second younger than the one before it.
func (fx *unfinishedFixture) queue(t *testing.T, tenant shared.ID, change *int64, n int) shared.ID {
	t.Helper()
	id := shared.NewID()
	for range n {
		f := newFinding(t, id)
		f.SetPriorityClassification(vulnerability.PriorityP3, "before")
		fx.repo.byAsset[id] = append(fx.repo.byAsset[id], f)
	}
	reason := scoring.ReasonAssetChange
	if change != nil {
		reason = scoring.ReasonScoringChange
	}
	fx.at = fx.at.Add(time.Second)
	fx.q.items = append(fx.q.items, scoring.QueueItem{TenantID: tenant, AssetID: id, Reason: reason, ScoringChangeID: change, EnqueuedAt: fx.at})
	return id
}

func (fx *unfinishedFixture) stamped(id shared.ID) int {
	n := 0
	for _, f := range fx.repo.byAsset[id] {
		if _, ok := fx.q.stamped[f.ID()]; ok {
			n++
		}
	}
	return n
}

// A pass whose time to start assets is over puts back the assets it did not
// start, as they were, and is not a failure.
func TestProcessQueue_OutOfTimeRequeuesOnlyTheUnstarted(t *testing.T) {
	fx := newUnfinishedFixture(t)
	tenant, change := shared.NewID(), int64(42)
	var ids []shared.ID
	for range 5 {
		ids = append(ids, fx.queue(t, tenant, &change, 1))
	}
	claimed := slices.Clone(fx.q.items)
	startUntil := time.Now().Add(50 * time.Millisecond)
	fx.repo.before = func(id shared.ID, _ int) error {
		if id == ids[1] { // the second asset outlasts the time to start
			time.Sleep(time.Until(startUntil) + 5*time.Millisecond)
		}
		return nil
	}

	res, err := fx.r.ProcessQueue(context.Background(), 10, 10, startUntil)
	if err != nil {
		t.Fatalf("running out of time is not a failure: %v", err)
	}
	if res.Checked != 2 || fx.stamped(ids[0]) != 1 || fx.stamped(ids[1]) != 1 {
		t.Fatalf("checked %d, want the two started assets finished and stamped", res.Checked)
	}
	if !slices.Equal(fx.q.requeued, ids[2:]) {
		t.Fatalf("requeued %d assets, want exactly the 3 not started", len(fx.q.requeued))
	}
	for i, it := range fx.q.returned {
		want := claimed[i+2]
		if it.Reason != want.Reason || it.ScoringChangeID == nil || *it.ScoringChangeID != change || !it.EnqueuedAt.Equal(want.EnqueuedAt) {
			t.Fatalf("returned %+v, want reason, change and place of %+v", it, want)
		}
	}
}

// A pass always finishes at least one asset, however short its time.
func TestProcessQueue_StartsOneAssetEvenOutOfTime(t *testing.T) {
	fx := newUnfinishedFixture(t)
	first, second := fx.queue(t, shared.NewID(), nil, 1), fx.queue(t, shared.NewID(), nil, 1)
	if _, err := fx.r.ProcessQueue(context.Background(), 10, 10, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if fx.stamped(first) != 1 || !slices.Equal(fx.q.requeued, []shared.ID{second}) {
		t.Fatalf("stamped %d, requeued %v: want the first done, the second back", fx.stamped(first), fx.q.requeued)
	}
}

// An asset cut off between two pages is unfinished: it is queued again with
// its scoring change, the page it stored is stamped, and over both passes every
// finding counts once in the change's summary.
func TestProcessQueue_HalfDoneAssetIsUnfinishedAndCountedOnce(t *testing.T) {
	fx := newUnfinishedFixture(t)
	tenant, change := shared.NewID(), int64(42)
	done := fx.queue(t, tenant, &change, 1)
	half := fx.queue(t, tenant, &change, 3) // two pages
	never := fx.queue(t, tenant, &change, 1)

	ctx, cancel := context.WithCancel(context.Background())
	fx.repo.before = func(id shared.ID, page int) error {
		if id == half && page == 2 {
			cancel()
		}
		return nil
	}
	if _, err := fx.r.ProcessQueue(ctx, 10, 10, time.Time{}); err == nil {
		t.Fatal("want the error of the asset that was cut off")
	}
	if fx.stamped(done) != 1 || fx.stamped(half) != 2 {
		t.Fatalf("stamped done=%d half=%d, want 1 and 2", fx.stamped(done), fx.stamped(half))
	}
	if len(fx.q.requeued) != 2 || !slices.Contains(fx.q.requeued, half) || !slices.Contains(fx.q.requeued, never) {
		t.Fatalf("requeued %v, want the half done and the not started asset only", fx.q.requeued)
	}

	// The next pass gets what was put back.
	fx.repo.before = nil
	fx.q.items, fx.q.returned = fx.q.returned, nil
	if _, err := fx.r.ProcessQueue(context.Background(), 10, 10, time.Time{}); err != nil {
		t.Fatal(err)
	}
	var total scoring.ChangeImpact
	for _, s := range fx.sum.got {
		if s.ChangeID != change || s.TenantID != tenant {
			t.Fatalf("impact on change %d of tenant %s", s.ChangeID, s.TenantID)
		}
		total.Add(s.ChangeImpact)
	}
	if total.Checked != 5 || total.Changed != 5 || total.Raised != 5 {
		t.Fatalf("both passes: %+v, want 5 checked, changed and raised once each", total)
	}
}

// One asset that fails does not make the others of its tenant run again.
func TestProcessQueue_OneFailingAssetDoesNotRepeatTheOthers(t *testing.T) {
	fx := newUnfinishedFixture(t)
	tenant := shared.NewID()
	a, bad, b := fx.queue(t, tenant, nil, 1), fx.queue(t, tenant, nil, 1), fx.queue(t, tenant, nil, 1)
	fx.repo.before = func(id shared.ID, _ int) error {
		if id == bad {
			return errors.New("bad row")
		}
		return nil
	}
	if _, err := fx.r.ProcessQueue(context.Background(), 10, 10, time.Time{}); err == nil {
		t.Fatal("want the asset's error")
	}
	if fx.stamped(a) != 1 || fx.stamped(b) != 1 || !slices.Equal(fx.q.requeued, []shared.ID{bad}) {
		t.Fatalf("stamped a=%d b=%d requeued=%v, want only the failing asset back", fx.stamped(a), fx.stamped(b), fx.q.requeued)
	}
	// It goes to the back, so it cannot hold up the assets behind it.
	if at := fx.q.returned[0].EnqueuedAt; !at.IsZero() {
		t.Fatalf("a failing asset keeps its place (%s), want the back of the queue", at)
	}
}

// A tenant with many older assets does not use up the pass before another
// tenant gets a turn.
func TestProcessQueue_TenantsTakeTurns(t *testing.T) {
	fx := newUnfinishedFixture(t)
	big, small := shared.NewID(), shared.NewID()
	b1, b2 := fx.queue(t, big, nil, 1), fx.queue(t, big, nil, 1)
	fx.queue(t, big, nil, 1)
	s1 := fx.queue(t, small, nil, 1)
	if _, err := fx.r.ProcessQueue(context.Background(), 10, 10, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if want := []shared.ID{b1, s1, b2}; !slices.Equal(fx.repo.reads[:3], want) {
		t.Fatalf("order %v, want %v", fx.repo.reads[:3], want)
	}
}

// An asset that another server recomputes now is not touched: it is queued
// again, at the back, and is not a failure.
func TestProcessQueue_AssetOfAnotherServerWaits(t *testing.T) {
	fx := newUnfinishedFixture(t)
	busy, free := fx.queue(t, shared.NewID(), nil, 1), fx.queue(t, shared.NewID(), nil, 1)
	fx.q.busy = map[shared.ID]bool{busy: true}
	if _, err := fx.r.ProcessQueue(t.Context(), 10, 10, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if fx.stamped(busy) != 0 || fx.stamped(free) != 1 || !slices.Equal(fx.q.requeued, []shared.ID{busy}) || !fx.q.returned[0].EnqueuedAt.IsZero() {
		t.Fatalf("stamped busy=%d free=%d, returned %+v", fx.stamped(busy), fx.stamped(free), fx.q.returned)
	}
}
