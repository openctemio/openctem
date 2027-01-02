package reclassify

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// --- fakes ---

type fakeFindingRepo struct {
	findings              []*vulnerability.Finding
	updated               []shared.ID
	lastTenant, lastAsset shared.ID
	updateErr             error
}

func (r *fakeFindingRepo) ListOpenByAssetAfter(_ context.Context, tenantID, assetID, after shared.ID, _ int) ([]*vulnerability.Finding, error) {
	if !after.IsZero() {
		return nil, nil
	}
	r.lastTenant, r.lastAsset = tenantID, assetID
	return r.findings, nil
}

func (r *fakeFindingRepo) ListUnrankedByAssetAfter(ctx context.Context, tenantID, assetID, after shared.ID, _ int64, limit int) ([]*vulnerability.Finding, error) {
	return r.ListOpenByAssetAfter(ctx, tenantID, assetID, after, limit)
}

func (r *fakeFindingRepo) Update(_ context.Context, f *vulnerability.Finding) error {
	if r.updateErr != nil {
		return r.updateErr
	}
	r.updated = append(r.updated, f.ID())
	return nil
}

type fakeAssetRepo struct {
	asset.Repository
	a   *asset.Asset
	err error
}

func (r *fakeAssetRepo) GetByID(_ context.Context, _, _ shared.ID) (*asset.Asset, error) {
	return r.a, r.err
}

// fakeClassifier classifies every finding it is given as P1 with a fixed
// reason, so a finding stored with another class changes and one already P1
// does not.
type fakeClassifier struct{ seen []shared.ID }

func (c *fakeClassifier) EnrichAndClassifyBatch(_ context.Context, _ shared.ID, fs []*vulnerability.Finding, _ map[shared.ID]*asset.Asset) error {
	for _, f := range fs {
		c.seen = append(c.seen, f.ID())
		f.SetPriorityClassification(vulnerability.PriorityP1, "fake")
	}
	return nil
}

type fakeSLA struct{ applied []shared.ID }

func (s *fakeSLA) ApplyBatch(_ context.Context, _ shared.ID, findings []*vulnerability.Finding) error {
	for _, f := range findings {
		s.applied = append(s.applied, f.ID())
	}
	return nil
}

type fakeQueue struct {
	scoring.PriorityQueue
	items    []scoring.QueueItem
	stamped  map[shared.ID]int64
	requeued []shared.ID
	returned []scoring.QueueItem
	impacts  []scoring.ChangeSummary
	busy     map[shared.ID]bool // assets another server recomputes
}

func (q *fakeQueue) LockAsset(_ context.Context, id shared.ID) (func(), bool, error) {
	return func() {}, !q.busy[id], nil
}

func (q *fakeQueue) AnyRanked(context.Context, shared.ID, shared.ID, int64, int64) (bool, error) {
	return false, nil
}

// recompute runs an ordinary pass of one asset.
func recompute(r *Reclassifier, tenantID, assetID shared.ID, version int64) (scoring.ChangeImpact, error) {
	p := &pass{item: scoring.QueueItem{TenantID: tenantID, AssetID: assetID}, version: version}
	err := r.reclassifyAsset(context.Background(), p)
	return p.impact, err
}

func (q *fakeQueue) Claim(_ context.Context, _, _ int) ([]scoring.QueueItem, error) {
	it := q.items
	q.items = nil
	return it, nil
}

func (q *fakeQueue) StampVersion(_ context.Context, _ shared.ID, ids []shared.ID, v int64) error {
	if q.stamped == nil {
		q.stamped = map[shared.ID]int64{}
	}
	for _, id := range ids {
		q.stamped[id] = v
	}
	return nil
}

func (q *fakeQueue) EnqueueAssets(_ context.Context, _ shared.ID, ids []shared.ID, _ string) error {
	q.requeued = append(q.requeued, ids...)
	return nil
}

func (q *fakeQueue) Requeue(ctx context.Context, tenantID shared.ID, items []scoring.QueueItem) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, it := range items {
		if it.TenantID != tenantID {
			return errors.New("item of another tenant")
		}
		q.requeued = append(q.requeued, it.AssetID)
	}
	q.returned = append(q.returned, items...)
	return nil
}

func (q *fakeQueue) Stats(context.Context) (scoring.QueueStats, error) {
	return scoring.QueueStats{}, nil
}

func (q *fakeQueue) EnqueueReconcile(context.Context, time.Duration) (int64, error) { return 0, nil }

func (q *fakeQueue) RecordImpact(ctx context.Context, tid shared.ID, change int64, im scoring.ChangeImpact) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for i := range q.impacts { // one row per tenant and change, like the table
		if s := &q.impacts[i]; s.TenantID == tid && s.ChangeID == change {
			s.Checked += im.Checked
			s.Changed += im.Changed
			s.Raised += im.Raised
			s.RaisedToP0 += im.RaisedToP0
			s.Lowered += im.Lowered
			s.DeadlinesTightened += im.DeadlinesTightened
			return nil
		}
	}
	q.impacts = append(q.impacts, scoring.ChangeSummary{TenantID: tid, ChangeID: change, ChangeImpact: im})
	return nil
}

// ClaimDrainedSummaries sends every recorded impact; one whose send fails
// stays pending, like the repository's savepoint.
func (q *fakeQueue) ClaimDrainedSummaries(ctx context.Context, _ int, send scoring.SummarySender) (int, error) {
	var pending []scoring.ChangeSummary
	var errs []error
	for _, s := range q.impacts {
		if send != nil {
			if err := send(ctx, nil, s); err != nil {
				pending = append(pending, s)
				errs = append(errs, err)
			}
		}
	}
	n := len(q.impacts) - len(pending)
	q.impacts = pending
	return n, errors.Join(errs...)
}

type fakeVersions struct{ v int64 }

func (f fakeVersions) CurrentVersion(context.Context, shared.ID, scoring.Kind) (int64, error) {
	return f.v, nil
}
func (fakeVersions) RegisterModels(context.Context) error { return nil }

func newFinding(t *testing.T, assetID shared.ID) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), assetID, vulnerability.FindingSourceManual, "tool", vulnerability.SeverityHigh, "f")
	if err != nil {
		t.Fatalf("new finding: %v", err)
	}
	return f
}

func newAsset(t *testing.T) *asset.Asset {
	t.Helper()
	a, err := asset.NewAsset("example.com", asset.AssetTypeDomain, asset.CriticalityHigh)
	if err != nil {
		t.Fatalf("new asset: %v", err)
	}
	return a
}

func TestReclassify_ListsOnlyOpenFindings(t *testing.T) {
	assetID := shared.NewID()
	tenantID := shared.NewID()
	repo := &fakeFindingRepo{}
	r := NewReclassifier(repo, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
	if _, err := recompute(r, tenantID, assetID, 0); err != nil {
		t.Fatal(err)
	}
	if repo.lastTenant != tenantID || repo.lastAsset != assetID {
		t.Fatalf("read asset %s of tenant %s, want %s of %s", repo.lastAsset, repo.lastTenant, assetID, tenantID)
	}
}

// A closed finding that reaches the pass anyway is left exactly as it was:
// not classified, not given a new deadline, not written, not stamped.
func TestReclassify_ClosedFindingStaysFrozen(t *testing.T) {
	assetID := shared.NewID()
	open := newFinding(t, assetID)
	closed := newFinding(t, assetID)
	if err := closed.TransitionStatus(vulnerability.FindingStatusFalsePositive, "fp", nil); err != nil {
		t.Fatalf("close: %v", err)
	}
	closed.SetPriorityClassification(vulnerability.PriorityP3, "at close")

	repo := &fakeFindingRepo{findings: []*vulnerability.Finding{open, closed}}
	cls := &fakeClassifier{}
	sla := &fakeSLA{}
	q := &fakeQueue{}
	r := NewReclassifier(repo, &fakeAssetRepo{a: newAsset(t)}, cls, logger.NewNop())
	r.SetSLARecomputer(sla)
	r.SetQueue(q, fakeVersions{v: 7})

	if _, err := recompute(r, shared.NewID(), assetID, 7); err != nil {
		t.Fatal(err)
	}
	for _, id := range append(append(cls.seen, sla.applied...), repo.updated...) {
		if id == closed.ID() {
			t.Fatal("the closed finding was recomputed")
		}
	}
	if _, ok := q.stamped[closed.ID()]; ok {
		t.Fatal("the closed finding was stamped")
	}
	if pc := closed.PriorityClass(); pc == nil || *pc != vulnerability.PriorityP3 {
		t.Fatalf("closed finding class = %v, want P3", pc)
	}
	if q.stamped[open.ID()] != 7 {
		t.Fatalf("open finding stamp = %d, want 7", q.stamped[open.ID()])
	}
}

func TestReclassify_RecomputesSLAAndPersistsChanges(t *testing.T) {
	assetID := shared.NewID()
	f1, f2 := newFinding(t, assetID), newFinding(t, assetID)
	repo := &fakeFindingRepo{findings: []*vulnerability.Finding{f1, f2}}
	sla := &fakeSLA{}
	r := NewReclassifier(repo, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
	r.SetSLARecomputer(sla)

	im, err := recompute(r, shared.NewID(), assetID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if im.Checked != 2 || len(sla.applied) != 2 || len(repo.updated) != 2 {
		t.Fatalf("checked=%d sla=%d updated=%d, want 2 each", im.Checked, len(sla.applied), len(repo.updated))
	}
	// A first classification is not a priority change.
	if im.Changed != 0 {
		t.Fatalf("changed = %d, want 0 for first classifications", im.Changed)
	}
}

// A pass that re-confirms the stored values writes nothing but still
// stamps the version (the finding is no longer stale).
func TestReclassify_UnchangedIsNotRewrittenButStamped(t *testing.T) {
	assetID := shared.NewID()
	same := newFinding(t, assetID)
	same.SetPriorityClassification(vulnerability.PriorityP1, "fake")
	repo := &fakeFindingRepo{findings: []*vulnerability.Finding{same}}
	q := &fakeQueue{}
	r := NewReclassifier(repo, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
	r.SetQueue(q, fakeVersions{v: 3})

	im, err := recompute(r, shared.NewID(), assetID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if im.Checked != 1 || im.Changed != 0 || len(repo.updated) != 0 {
		t.Fatalf("checked=%d changed=%d updated=%d", im.Checked, im.Changed, len(repo.updated))
	}
	if q.stamped[same.ID()] != 3 {
		t.Fatalf("stamp = %d, want 3", q.stamped[same.ID()])
	}
}

// A failed write is not stamped and the tenant's assets go back in the
// queue.
func TestProcessQueue_FailedPassIsRequeuedAndNotStamped(t *testing.T) {
	assetID := shared.NewID()
	tid := shared.NewID()
	f := newFinding(t, assetID)
	repo := &fakeFindingRepo{findings: []*vulnerability.Finding{f}, updateErr: errors.New("db down")}
	q := &fakeQueue{items: []scoring.QueueItem{{TenantID: tid, AssetID: assetID, Reason: scoring.ReasonNewFinding}}}
	r := NewReclassifier(repo, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
	r.SetQueue(q, fakeVersions{v: 5})

	res, err := r.ProcessQueue(context.Background(), 10, 5, time.Time{})
	if err == nil {
		t.Fatal("want the persist error")
	}
	if res.Claimed != 1 {
		t.Fatalf("claimed = %d", res.Claimed)
	}
	if len(q.requeued) != 1 || q.requeued[0] != assetID {
		t.Fatalf("requeued = %v", q.requeued)
	}
	if _, ok := q.stamped[f.ID()]; ok {
		t.Fatal("a finding whose write failed was stamped")
	}
}

func TestReclassify_MissingAssetIsASoftMiss(t *testing.T) {
	r := NewReclassifier(&fakeFindingRepo{}, &fakeAssetRepo{err: shared.ErrNotFound}, &fakeClassifier{}, logger.NewNop())
	im, err := recompute(r, shared.NewID(), shared.NewID(), 0)
	if err != nil || im.Checked != 0 {
		t.Fatalf("im=%+v err=%v", im, err)
	}
}

type captureSummaries struct{ got []scoring.ChangeSummary }

func (c *captureSummaries) PublishScoringSummaryInTx(_ context.Context, _ *sql.Tx, s scoring.ChangeSummary) error {
	c.got = append(c.got, s)
	return nil
}

// A pass queued by a scoring change records its counts on the change and
// sends one summary; a pass queued by anything else records nothing.
func TestProcessQueue_ScoringChangeSendsOneSummary(t *testing.T) {
	tid := shared.NewID()
	a1, a2, a3 := shared.NewID(), shared.NewID(), shared.NewID()
	f1, f2 := newFinding(t, a1), newFinding(t, a2)
	f1.SetPriorityClassification(vulnerability.PriorityP3, "before")
	f2.SetPriorityClassification(vulnerability.PriorityP3, "before")
	change := int64(42)
	q := &fakeQueue{items: []scoring.QueueItem{
		{TenantID: tid, AssetID: a1, Reason: scoring.ReasonScoringChange, ScoringChangeID: &change},
		{TenantID: tid, AssetID: a2, Reason: scoring.ReasonScoringChange, ScoringChangeID: &change},
		{TenantID: tid, AssetID: a3, Reason: scoring.ReasonNewFinding},
	}}
	repo := &perAssetRepo{byAsset: map[shared.ID][]*vulnerability.Finding{a1: {f1}, a2: {f2}}}
	sum := &captureSummaries{}
	r := NewReclassifier(repo, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
	r.SetQueue(q, fakeVersions{v: 9})
	r.SetSummaryPublisher(sum)

	if _, err := r.ProcessQueue(context.Background(), 10, 10, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(sum.got) != 1 {
		t.Fatalf("summaries = %d, want exactly 1", len(sum.got))
	}
	got := sum.got[0]
	if got.ChangeID != change || got.TenantID != tid || got.Changed != 2 || got.Raised != 2 || got.RaisedToP0 != 0 {
		t.Fatalf("summary = %+v, want 2 raised for change 42", got)
	}
}

// ctxClassifier records which passes ran as part of a model change.
type ctxClassifier struct {
	fakeClassifier
	model []bool
}

func (c *ctxClassifier) EnrichAndClassifyBatch(ctx context.Context, tid shared.ID, fs []*vulnerability.Finding, as map[shared.ID]*asset.Asset) error {
	_, ok := scoring.ModelChangeFrom(ctx)
	c.model = append(c.model, ok)
	return c.fakeClassifier.EnrichAndClassifyBatch(ctx, tid, fs, as)
}

// An asset that waited for another reason when the model changed is part of the change.
func TestProcessQueue_ModelChangeWinsOverTheReason(t *testing.T) {
	tid, a1, a2 := shared.NewID(), shared.NewID(), shared.NewID()
	f1, f2 := newFinding(t, a1), newFinding(t, a2)
	f1.SetPriorityClassification(vulnerability.PriorityP3, "before")
	f2.SetPriorityClassification(vulnerability.PriorityP3, "before")
	q := &fakeQueue{items: []scoring.QueueItem{
		{TenantID: tid, AssetID: a1, Reason: scoring.ReasonAssetChange, Model: &scoring.ModelChange{ID: 7, At: time.Now()}},
		{TenantID: tid, AssetID: a2, Reason: scoring.ReasonAssetChange},
	}}
	cls, sum := &ctxClassifier{}, &captureSummaries{}
	r := NewReclassifier(&perAssetRepo{byAsset: map[shared.ID][]*vulnerability.Finding{a1: {f1}, a2: {f2}}}, &fakeAssetRepo{a: newAsset(t)}, cls, logger.NewNop())
	r.SetQueue(q, fakeVersions{v: 9})
	r.SetSummaryPublisher(sum)
	if _, err := r.ProcessQueue(t.Context(), 10, 10, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(cls.model) != 2 || !cls.model[0] || cls.model[1] {
		t.Errorf("passes of the model change: %v, want the first only", cls.model)
	}
	if len(sum.got) != 1 || sum.got[0].ChangeID != 7 || sum.got[0].Changed != 1 {
		t.Errorf("summaries %+v, want one of change 7", sum.got)
	}
}

type brokenSLA struct{}

func (brokenSLA) ApplyBatch(context.Context, shared.ID, []*vulnerability.Finding) error {
	return errors.New("policy not read")
}

// Without its due dates a pass of the new model is not finished: counted later
// as an ordinary pass, a first due date would start at the detection.
func TestProcessQueue_ModelChangeWaitsForDueDates(t *testing.T) {
	tid, aid := shared.NewID(), shared.NewID()
	f := newFinding(t, aid)
	for _, model := range []*scoring.ModelChange{{ID: 7, At: time.Now()}, nil} {
		q := &fakeQueue{items: []scoring.QueueItem{{TenantID: tid, AssetID: aid, Reason: scoring.ReasonAssetChange, Model: model}}}
		r := NewReclassifier(&perAssetRepo{byAsset: map[shared.ID][]*vulnerability.Finding{aid: {f}}}, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
		r.SetQueue(q, fakeVersions{v: 9})
		r.SetSLARecomputer(brokenSLA{})
		_, err := r.ProcessQueue(t.Context(), 10, 10, time.Time{})
		if waits := model != nil; (err != nil) != waits || (len(q.requeued) == 1) != waits || (len(q.stamped) == 0) != waits {
			t.Errorf("model change %v: error %v, queued again %d, stamped %d", waits, err, len(q.requeued), len(q.stamped))
		}
	}
}

// perAssetRepo serves each asset its own findings.
type perAssetRepo struct {
	fakeFindingRepo
	byAsset map[shared.ID][]*vulnerability.Finding
}

func (r *perAssetRepo) ListOpenByAssetAfter(_ context.Context, _, assetID, after shared.ID, _ int) ([]*vulnerability.Finding, error) {
	if !after.IsZero() {
		return nil, nil
	}
	return r.byAsset[assetID], nil
}

func (r *perAssetRepo) ListUnrankedByAssetAfter(ctx context.Context, tenantID, assetID, after shared.ID, _ int64, limit int) ([]*vulnerability.Finding, error) {
	return r.ListOpenByAssetAfter(ctx, tenantID, assetID, after, limit)
}

// classAtSLA records the class each finding had when the SLA step ran.
type classAtSLA struct {
	got map[shared.ID]vulnerability.PriorityClass
}

func (s *classAtSLA) ApplyBatch(_ context.Context, _ shared.ID, fs []*vulnerability.Finding) error {
	for _, f := range fs {
		s.got[f.ID()] = *f.PriorityClass()
	}
	return nil
}

func newMatch(t *testing.T, assetID shared.ID, tool string, conf int) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), assetID, vulnerability.FindingSourceVA, tool, vulnerability.SeverityHigh, "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SetConfidence(&conf); err != nil {
		t.Fatal(err)
	}
	return f
}

// The classifier puts every finding at P1. A potential version match (below
// 80, not KEV, not confirmed) must come out at P2, and a stored P1 (the state
// the uncapped pass left in production) is brought back and persisted: the
// next pass is the data fix. Other findings keep what the classifier gave.
func TestReclassify_AppliesPotentialMatchCap(t *testing.T) {
	assetID := shared.NewID()
	potential := newMatch(t, assetID, softwarematch.ToolName, 65)
	potential.SetPriorityClassification(vulnerability.PriorityP1, "uncapped by an earlier pass")
	likely := newMatch(t, assetID, softwarematch.ToolName, 85)
	kev := newMatch(t, assetID, softwarematch.ToolName, 65)
	kev.SetIsInKEV(true)
	other := newMatch(t, assetID, "trivy", 65)
	hosted := newMatch(t, assetID, softwarematch.ToolName, 90)
	hosted.SetMetadata("version_match", map[string]any{"hosted_by": "LadiPage"})
	for _, f := range []*vulnerability.Finding{likely, kev, other, hosted} {
		f.SetPriorityClassification(vulnerability.PriorityP1, "fake")
	}

	repo := &fakeFindingRepo{findings: []*vulnerability.Finding{potential, likely, kev, other, hosted}}
	sla := &classAtSLA{got: map[shared.ID]vulnerability.PriorityClass{}}
	r := NewReclassifier(repo, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
	r.SetSLARecomputer(sla)

	impact, err := recompute(r, shared.NewID(), assetID, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[*vulnerability.Finding]vulnerability.PriorityClass{
		potential: vulnerability.PriorityP2, likely: vulnerability.PriorityP1,
		kev: vulnerability.PriorityP1, other: vulnerability.PriorityP1, hosted: vulnerability.PriorityP3,
	}
	for f, c := range want {
		if got := *f.PriorityClass(); got != c {
			t.Errorf("finding %s: class %s, want %s", f.ToolName(), got, c)
		}
	}
	if got := sla.got[potential.ID()]; got != vulnerability.PriorityP2 {
		t.Errorf("SLA step saw %s for the potential match, want P2 (cap before SLA)", got)
	}
	if impact.Lowered != 2 || impact.Changed != 2 {
		t.Errorf("impact = %+v, want two lowered", impact)
	}
	if len(repo.updated) != 2 {
		t.Errorf("persisted %v, want the potential and the hosted match only", repo.updated)
	}
}

// A second pass finds nothing to change: the cap is stable, not a flip-flop.
func TestReclassify_PotentialMatchCapIsStable(t *testing.T) {
	assetID := shared.NewID()
	potential := newMatch(t, assetID, softwarematch.ToolName, 65)
	repo := &fakeFindingRepo{findings: []*vulnerability.Finding{potential}}
	r := NewReclassifier(repo, &fakeAssetRepo{a: newAsset(t)}, &fakeClassifier{}, logger.NewNop())
	for i := 0; i < 2; i++ {
		if _, err := recompute(r, shared.NewID(), assetID, 0); err != nil {
			t.Fatal(err)
		}
	}
	if len(repo.updated) != 1 {
		t.Fatalf("persisted %d times, want 1 (second pass unchanged)", len(repo.updated))
	}
}

// ruleDueClassifier is an organization whose notice period ended and whose
// findings the job has not queued yet.
type ruleDueClassifier struct {
	fakeClassifier
	control []bool
}

func (c *ruleDueClassifier) ControlRuleContext(ctx context.Context, _ shared.ID) context.Context {
	return scoring.WithControlRule(ctx)
}

func (c *ruleDueClassifier) EnrichAndClassifyBatch(ctx context.Context, tid shared.ID, fs []*vulnerability.Finding, as map[shared.ID]*asset.Asset) error {
	c.control = append(c.control, scoring.ControlRuleFrom(ctx))
	return c.fakeClassifier.EnrichAndClassifyBatch(ctx, tid, fs, as)
}

type ruleSLA struct{ control []bool }

func (s *ruleSLA) ApplyBatch(ctx context.Context, _ shared.ID, _ []*vulnerability.Finding) error {
	s.control = append(s.control, scoring.ControlRuleFrom(ctx))
	return nil
}

// A queued recompute for any other reason, in that gap, ranks and dates as the
// control rule does: no deadline in the past, no event per finding.
func TestProcessQueue_RecomputeAfterTheEndDateFollowsTheControlRule(t *testing.T) {
	tid, a := shared.NewID(), shared.NewID()
	q := &fakeQueue{items: []scoring.QueueItem{{TenantID: tid, AssetID: a, Reason: scoring.ReasonAssetChange}}}
	cls, slas := &ruleDueClassifier{}, &ruleSLA{}
	r := NewReclassifier(&perAssetRepo{byAsset: map[shared.ID][]*vulnerability.Finding{a: {newFinding(t, a)}}}, &fakeAssetRepo{a: newAsset(t)}, cls, logger.NewNop())
	r.SetSLARecomputer(slas)
	r.SetQueue(q, fakeVersions{v: 9})
	if _, err := r.ProcessQueue(t.Context(), 10, 10, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(cls.control) != 1 || !cls.control[0] || len(slas.control) != 1 || !slas.control[0] {
		t.Fatalf("control rule recompute: classify %v, deadlines %v, want true", cls.control, slas.control)
	}
}
