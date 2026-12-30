package integration

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/reclassify"
	"github.com/openctemio/openctem/server/internal/app/sla"
	"github.com/openctemio/openctem/server/internal/infra/controller"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A new priority model ranks an asset with more findings than one run holds
// over several runs (docs/architecture/scoring-versions.md). A page is 500
// findings; a run whose time to start assets is over computes one page.

const largeAsset = 1300 // three pages

// largeFixture is one worker whose run can be cut off like by its limit.
type largeFixture struct {
	scoringFixture
	model  int64
	events *capturePriorityEvents
	box    *captureScoringSummaries
	hook   *pageHook
	writer *failingWriter
}

// pageHook runs before every page is computed.
type pageHook struct {
	reclassify.PriorityClassifier
	before func()
}

func (h *pageHook) EnrichAndClassifyBatch(ctx context.Context, tid shared.ID, fs []*vulnerability.Finding, as map[shared.ID]*asset.Asset) error {
	if h.before != nil {
		h.before()
	}
	return h.PriorityClassifier.EnrichAndClassifyBatch(ctx, tid, fs, as)
}

// failingWriter refuses the writes that fail says.
type failingWriter struct {
	reclassify.PriorityWriter
	fail func() bool
}

func (w *failingWriter) SavePriorities(ctx context.Context, tid shared.ID, fs []*vulnerability.Finding) (int, error) {
	if w.fail != nil && w.fail() {
		return 0, errors.New("page not written")
	}
	return w.PriorityWriter.SavePriorities(ctx, tid, fs)
}

func newLargeFixture(t *testing.T) *largeFixture {
	t.Helper()
	fx := &largeFixture{scoringFixture: newScoringFixture(t), events: &capturePriorityEvents{}, box: &captureScoringSummaries{}}
	fx.model = fx.newModel(t)
	fx.cls.SetChangePublisher(fx.events)
	fx.hook = &pageHook{PriorityClassifier: fx.cls}
	fx.writer = &failingWriter{PriorityWriter: fx.scoring}
	fx.recl = reclassify.NewReclassifier(fx.findings, fx.assets, fx.hook, logger.NewNop())
	fx.recl.SetQueue(fx.scoring, fx.scoring)
	fx.recl.SetWriter(fx.writer)
	fx.recl.SetSummaryPublisher(fx.box)
	fx.recl.SetSLARecomputer(sla.NewApplier(sla.NewService(postgres.NewSLAPolicyRepository(&postgres.DB{DB: fx.db}), logger.NewNop())))
	fx.exec(t, `DELETE FROM finding_priority_queue`) // rows of other tests would take the runs
	return fx
}

func (fx *largeFixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := fx.db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func (fx *largeFixture) count(t *testing.T, aid shared.ID, cond string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.db.QueryRowContext(t.Context(), `SELECT count(*) FROM findings WHERE asset_id = $1 AND (`+cond+`)`, append([]any{aid.String()}, args...)...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// organization has a rule for critical findings and one for critical assets.
func (fx *largeFixture) organization(t *testing.T) shared.ID {
	t.Helper()
	tid := fx.newTenant(t)
	fx.addRule(t, tid, "critical", "P0")
	fx.exec(t, `INSERT INTO priority_override_rules (tenant_id, name, description, priority_class, conditions, is_active, evaluation_order)
		VALUES ($1, 'critical asset', '', 'P0', '[{"field":"asset_criticality","operator":"eq","value":"critical"}]', true, 1)`, tid.String())
	return tid
}

// old adds an asset with n open findings as the model before left them: all
// P3, half of them critical, no deadline, found 60 days ago; and queues it.
func (fx *largeFixture) old(t *testing.T, tid shared.ID, name string, n int) shared.ID {
	t.Helper()
	aid := fx.newLargeAsset(t, tid, name, n, "{P3,P3}")
	fx.exec(t, `UPDATE findings SET created_at = now() - interval '60 days', first_detected_at = now() - interval '60 days',
		priority_version = 0, sla_deadline = NULL WHERE asset_id = $1`, aid.String())
	fx.exec(t, `DELETE FROM finding_priority_queue WHERE asset_id = $1`, aid.String())
	if err := fx.scoring.EnqueueAssets(t.Context(), tid, []shared.ID{aid}, scoring.ReasonReconcile); err != nil {
		t.Fatal(err)
	}
	return aid
}

// run is one run of the worker: its time to start assets is over at once, and
// while the model has findings to rank it is cut off before its third page.
func (fx *largeFixture) run(t *testing.T) error {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var unranked int
	if err := fx.db.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE is_open_finding_status(status) AND priority_version < $1
		AND asset_id IN (SELECT asset_id FROM finding_priority_queue)`, fx.model).Scan(&unranked); err != nil {
		t.Fatal(err)
	}
	pages := 0
	fx.hook.before = func() {
		if pages++; pages == 3 && unranked > 0 {
			cancel()
		}
	}
	defer func() { fx.hook.before = nil }()
	_, err := fx.recl.ProcessQueue(ctx, 200, 50, time.Now().Add(-time.Second))
	return err
}

// finish runs the worker until the assets are not queued.
func (fx *largeFixture) finish(t *testing.T, ids ...shared.ID) {
	t.Helper()
	for range 20 {
		left := false
		for _, id := range ids {
			left = left || fx.queued(t, id)
		}
		if !left {
			return
		}
		_ = fx.run(t)
	}
	t.Fatal("the assets are not finished after 20 runs")
}

type impactRow struct{ checked, changed, raised, p0, lowered, tightened, named, sent int }

// impact is the summary row of the model for the organization.
func (fx *largeFixture) impact(t *testing.T, tid shared.ID) impactRow {
	t.Helper()
	var r impactRow
	err := fx.db.QueryRowContext(t.Context(), `SELECT findings_checked, findings_changed, findings_raised, raised_to_p0, findings_lowered,
			deadlines_tightened, summaries_sent, (SELECT count(*) FROM scoring_change_p0_findings p WHERE p.tenant_id = $1 AND p.scoring_change_id = $2)
		FROM scoring_change_impacts WHERE tenant_id = $1 AND scoring_change_id = $2`, tid.String(), fx.model).
		Scan(&r.checked, &r.changed, &r.raised, &r.p0, &r.lowered, &r.tightened, &r.sent, &r.named)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return r
}

// uninterrupted ranks the same asset of another organization in one run.
func (fx *largeFixture) uninterrupted(t *testing.T) impactRow {
	t.Helper()
	tid := fx.organization(t)
	aid := fx.old(t, tid, "reference", largeAsset)
	fx.drain(t, aid)
	r := fx.impact(t, tid)
	if r.checked != largeAsset || r.p0 != largeAsset/2 || r.named != largeAsset/2 || r.sent != 1 {
		t.Fatalf("one run: %+v", r)
	}
	return r
}

func (fx *largeFixture) ranked(t *testing.T, tid, aid shared.ID) {
	t.Helper()
	if n := fx.count(t, aid, `is_open_finding_status(status) AND priority_version IS DISTINCT FROM $2`, fx.version(t, tid)); n != 0 {
		t.Errorf("%d open findings do not have the current version", n)
	}
}

func TestLargeAsset_FinishesOverSeveralRuns(t *testing.T) {
	fx := newLargeFixture(t)
	want := fx.uninterrupted(t)
	tid := fx.organization(t)
	aid := fx.old(t, tid, "large-runs", largeAsset)

	for i, ranked := range []int{500, 1000, 1300} {
		if err := fx.run(t); err != nil {
			t.Errorf("run %d: a stopped pass is unfinished work, not an error: %v", i+1, err)
		}
		if n := fx.count(t, aid, `priority_version >= $2`, fx.model); n != ranked {
			t.Errorf("%d findings ranked after run %d, want %d", n, i+1, ranked)
		}
		if ranked == 1300 {
			break
		}
		if !fx.queued(t, aid) || len(fx.box.forTenant(tid)) != 0 {
			t.Error("half ranked: want the asset queued and no summary")
		}
		// A day's figures of a half ranked asset name the older version.
		if _, err := controller.NewRiskSnapshotController(fx.db, logger.NewNop()).Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		var oldest sql.NullInt64
		if err := fx.db.QueryRowContext(t.Context(), `SELECT priority_version FROM risk_snapshots WHERE tenant_id = $1`, tid.String()).Scan(&oldest); err != nil || !oldest.Valid || oldest.Int64 != 0 {
			t.Errorf("snapshot version %v (%v), want the oldest one, 0", oldest, err)
		}
	}
	fx.finish(t, aid)
	fx.ranked(t, tid, aid)
	if got := fx.impact(t, tid); got != want {
		t.Errorf("counts over several runs %+v, in one run %+v", got, want)
	}
	if got := fx.box.forTenant(tid); len(got) != 1 || got[0].Checked != largeAsset || got[0].RaisedToP0 != largeAsset/2 {
		t.Errorf("summaries %+v, want one with every finding", got)
	}
	if n := fx.events.forTenant(tid); n != 0 {
		t.Errorf("%d single messages, want 0", n)
	}
	// Found 60 days ago: a deadline counted from then has passed.
	if n := fx.count(t, aid, `sla_deadline IS NULL OR sla_deadline < now()`); n != 0 {
		t.Errorf("%d first deadlines are missing or not counted from the change", n)
	}
}

// The process dies between two pages: nothing is put back. The reconcile of
// the next start queues the asset.
func TestLargeAsset_KilledBetweenPages(t *testing.T) {
	fx := newLargeFixture(t)
	want := fx.uninterrupted(t)
	tid := fx.organization(t)
	aid := fx.old(t, tid, "large-killed", largeAsset)
	pages := 0
	fx.hook.before = func() {
		if pages++; pages == 2 {
			panic("killed")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = fx.recl.ProcessQueue(t.Context(), 200, 50, time.Time{})
	}()
	fx.hook.before = nil
	if n := fx.count(t, aid, `priority_version >= $2`, fx.model); n != 500 || fx.queued(t, aid) {
		t.Errorf("%d ranked, queued %t after the kill, want 500 and no row", n, fx.queued(t, aid))
	}
	if _, err := fx.scoring.EnqueueReconcile(t.Context(), time.Hour); err != nil {
		t.Fatal(err)
	}
	fx.exec(t, `DELETE FROM finding_priority_queue WHERE asset_id <> $1`, aid.String())
	fx.finish(t, aid)
	fx.ranked(t, tid, aid)
	if got := fx.impact(t, tid); got != want {
		t.Errorf("counts after a kill %+v, in one run %+v", got, want)
	}
}

// An event between two runs concerns the findings already ranked too, and its
// queue row is the one the next run takes.
func TestLargeAsset_EventBetweenRuns(t *testing.T) {
	fx := newLargeFixture(t)
	tid := fx.organization(t)
	aid := fx.old(t, tid, "large-event", largeAsset)
	_ = fx.run(t)
	fx.exec(t, `UPDATE assets SET criticality = 'critical' WHERE id = $1`, aid.String()) // every finding is P0 now
	fx.finish(t, aid)
	fx.ranked(t, tid, aid)
	if n := fx.count(t, aid, `priority_class IS DISTINCT FROM 'P0'`); n != 0 {
		t.Errorf("%d findings do not know of the event", n)
	}
	if got := fx.impact(t, tid); got.checked != largeAsset || got.sent != 1 {
		t.Errorf("counts %+v, want every finding once and one summary", got)
	}
}

// Changed settings between two runs make the ranked findings stale again.
// What they move is the change's own summary.
func TestLargeAsset_SettingsBetweenRuns(t *testing.T) {
	fx := newLargeFixture(t)
	tid := fx.organization(t)
	aid := fx.old(t, tid, "large-settings", largeAsset)
	_ = fx.run(t)
	fx.addRule(t, tid, "low", "P1")
	fx.finish(t, aid)
	fx.ranked(t, tid, aid)
	if n := fx.count(t, aid, `priority_class <> CASE severity WHEN 'low' THEN 'P1' ELSE 'P0' END`); n != 0 {
		t.Errorf("%d findings do not follow the new rule", n)
	}
	if got := fx.impact(t, tid); got.checked != largeAsset || got.sent != 1 {
		t.Errorf("counts %+v, want every finding once and one summary", got)
	}
	if got := fx.box.forTenant(tid); len(got) != 2 {
		t.Errorf("summaries %+v, want the model's and the rule's", got)
	}
	if n := fx.events.forTenant(tid); n != 0 {
		t.Errorf("%d single messages, want 0", n)
	}
}

// Findings that appear, close, reopen or carry a person's class between runs.
func TestLargeAsset_FindingsChangeBetweenRuns(t *testing.T) {
	fx := newLargeFixture(t)
	tid := fx.organization(t)
	aid := fx.old(t, tid, "large-moves", largeAsset)
	pick := func(cond string) shared.ID {
		t.Helper()
		var s string
		if err := fx.db.QueryRowContext(t.Context(), `SELECT id FROM findings WHERE asset_id = $1 AND severity = 'critical' AND `+cond+` ORDER BY id DESC LIMIT 1`, aid.String()).Scan(&s); err != nil {
			t.Fatal(err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	manual := pick(`true`)
	fx.exec(t, `UPDATE findings SET priority_class_override = true, priority_class = 'P2' WHERE id = $1`, manual.String())
	reopened := pick(`NOT priority_class_override`)
	fx.exec(t, `UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, reopened.String())
	_ = fx.run(t)
	closed := pick(`status = 'new' AND priority_version = 0 AND NOT priority_class_override`)
	fx.exec(t, `UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, closed.String())
	fx.exec(t, `UPDATE findings SET status = 'new', resolved_at = NULL WHERE id = $1`, reopened.String())
	added := fx.newFinding(t, tid, aid, vulnerability.SeverityCritical, "large-moves-added")
	fx.finish(t, aid)
	fx.ranked(t, tid, aid)
	for name, tc := range map[string]struct {
		id    shared.ID
		class string
	}{"manual": {manual, "P2"}, "reopened": {reopened, "P0"}, "closed": {closed, "P3"}, "new": {added, "P0"}} {
		if got := fx.row(t, tid, tc.id); got.class != tc.class {
			t.Errorf("%s finding is %s, want %s", name, got.class, tc.class)
		}
	}
	if got := fx.row(t, tid, closed); got.version.Int64 != 0 || got.deadline.Valid {
		t.Errorf("the closed finding was ranked: %+v", got)
	}
	// 1300, one closed, one added.
	if got := fx.impact(t, tid); got.checked != largeAsset || got.sent != 1 {
		t.Errorf("counts %+v, want every open finding once and one summary", got)
	}
}

// Only findings with a person's class are left after the first run: the runs
// that end the asset still belong to the model and count each finding once.
func TestLargeAsset_OnlyManualClassesLeft(t *testing.T) {
	fx := newLargeFixture(t)
	tid := fx.organization(t)
	aid := fx.old(t, tid, "large-manual", largeAsset)
	fx.exec(t, `UPDATE findings SET priority_class_override = true WHERE asset_id = $1
		AND id NOT IN (SELECT id FROM findings WHERE asset_id = $1 ORDER BY id LIMIT 500)`, aid.String())
	fx.finish(t, aid)
	fx.ranked(t, tid, aid)
	if got := fx.impact(t, tid); got.checked != largeAsset {
		t.Errorf("checked %d, want %d", got.checked, largeAsset)
	}
	if n := fx.count(t, aid, `sla_deadline < now()`); n != 0 {
		t.Errorf("%d first deadlines are not counted from the change", n)
	}
}

// A page that cannot be stored is not stamped and holds up no other page.
func TestLargeAsset_FailingPage(t *testing.T) {
	fx := newLargeFixture(t)
	want := fx.uninterrupted(t)
	tid := fx.organization(t)
	aid := fx.old(t, tid, "large-failing", largeAsset)
	writes := 0
	fx.writer.fail = func() bool { writes++; return writes == 2 }
	if _, err := fx.recl.ProcessQueue(t.Context(), 200, 50, time.Time{}); err == nil {
		t.Error("want the error of the page")
	}
	fx.writer.fail = nil
	if n := fx.count(t, aid, `priority_version >= $2 AND sla_deadline IS NULL`, fx.model); n != 0 {
		t.Errorf("%d findings are stamped but were not stored", n)
	}
	if n := fx.count(t, aid, `priority_version >= $2`, fx.model); n != 800 {
		t.Errorf("%d findings ranked, want the 800 of the other pages", n)
	}
	fx.finish(t, aid)
	fx.ranked(t, tid, aid)
	if got := fx.impact(t, tid); got != want {
		t.Errorf("counts with a failing page %+v, in one run %+v", got, want)
	}
}

// Another organization's small asset waits for one page of the large one.
func TestLargeAsset_DoesNotHoldUpOthers(t *testing.T) {
	fx := newLargeFixture(t)
	big, small := fx.organization(t), fx.organization(t)
	large := fx.old(t, big, "large-big", largeAsset)
	little := fx.old(t, small, "large-little", 3)
	for range 2 {
		if err := fx.run(t); err != nil {
			t.Errorf("run: %v", err)
		}
	}
	if n := fx.count(t, little, `priority_version >= $2`, fx.model); n != 3 {
		t.Errorf("%d of 3 findings of the other organization ranked after two runs", n)
	}
	if got := fx.box.forTenant(small); len(got) != 1 || got[0].Checked != 3 {
		t.Errorf("its summaries %+v, want one", got)
	}
	fx.finish(t, large, little)
	fx.ranked(t, big, large)
	if a, b := fx.impact(t, big), fx.impact(t, small); a.checked != largeAsset || b.checked != 3 {
		t.Errorf("checked %d and %d, want each organization its own", a.checked, b.checked)
	}
}

// Two servers: the asset one of them recomputes is left alone by the other
// and stays queued, so what an event changed is computed after it.
func TestLargeAsset_TwoServers(t *testing.T) {
	fx := newLargeFixture(t)
	tid := fx.organization(t)
	aid := fx.old(t, tid, "large-two", largeAsset)
	second := reclassify.NewReclassifier(fx.findings, fx.assets, fx.cls, logger.NewNop())
	second.SetQueue(fx.scoring, fx.scoring)
	second.SetWriter(fx.scoring)
	pages := 0
	fx.hook.before = func() {
		if pages++; pages != 2 {
			return
		}
		// While the first server works with the asset as it was.
		fx.exec(t, `UPDATE assets SET criticality = 'critical' WHERE id = $1`, aid.String())
		if _, err := second.ProcessQueue(t.Context(), 200, 50, time.Time{}); err != nil {
			t.Errorf("second server: %v", err)
		}
	}
	if _, err := fx.recl.ProcessQueue(t.Context(), 200, 50, time.Time{}); err != nil {
		t.Fatal(err)
	}
	fx.hook.before = nil
	if !fx.queued(t, aid) {
		t.Error("the event is not queued any more")
	}
	fx.drain(t, aid)
	if n := fx.count(t, aid, `priority_class IS DISTINCT FROM 'P0'`); n != 0 {
		t.Errorf("%d findings do not know of the event", n)
	}
	if got := fx.impact(t, tid); got.checked != largeAsset {
		t.Errorf("checked %d, want %d", got.checked, largeAsset)
	}
}
