package integration

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/reclassify"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type queueRow struct {
	reason string
	change *int64
	at     time.Time
}

func (fx scoringFixture) queueRow(t *testing.T, aid shared.ID) queueRow {
	t.Helper()
	var r queueRow
	if err := fx.db.QueryRowContext(context.Background(), `SELECT reason, scoring_change_id, enqueued_at FROM finding_priority_queue WHERE asset_id = $1`,
		aid.String()).Scan(&r.reason, &r.change, &r.at); err != nil {
		t.Fatalf("asset %s is not queued: %v", aid, err)
	}
	return r
}

func (fx scoringFixture) claimOwn(t *testing.T, tid shared.ID) []scoring.QueueItem {
	t.Helper()
	items, err := fx.scoring.Claim(context.Background(), 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var own []scoring.QueueItem
	for _, it := range items {
		if it.TenantID == tid {
			own = append(own, it)
		}
	}
	return own
}

// Requeue puts a claimed asset back as it was, never another tenant's.
func TestPriorityQueue_RequeueKeepsReasonChangeAndPlace(t *testing.T) {
	fx := newScoringFixture(t)
	ctx := context.Background()
	tid, other := fx.newTenant(t), fx.newTenant(t)
	aid := fx.newAsset(t, tid, "github.com/acme/requeue")
	foreign := fx.newAsset(t, other, "github.com/acme/requeue-foreign")
	fx.newFinding(t, tid, aid, vulnerability.SeverityHigh, "requeue-high")
	fx.addRule(t, tid, "high", "P1")
	fx.claimOwn(t, other)
	if _, err := fx.scoring.EnqueueReconcile(ctx, 0); err != nil { // the claim above took every tenant's rows
		t.Fatal(err)
	}
	before := fx.queueRow(t, aid)
	if before.reason != scoring.ReasonScoringChange || before.change == nil {
		t.Fatalf("row %+v, want one queued by the rule", before)
	}
	items := fx.claimOwn(t, tid)
	if len(items) != 1 || fx.queued(t, aid) {
		t.Fatalf("claimed %d, queued %t", len(items), fx.queued(t, aid))
	}
	items = append(items, scoring.QueueItem{TenantID: tid, AssetID: foreign, Reason: scoring.ReasonAssetChange})
	if err := fx.scoring.Requeue(ctx, tid, items); err != nil {
		t.Fatal(err)
	}
	after := fx.queueRow(t, aid)
	if after.reason != before.reason || after.change == nil || *after.change != *before.change || !after.at.Equal(before.at) {
		t.Fatalf("requeued as %+v, want %+v", after, before)
	}
	if fx.queued(t, foreign) {
		t.Fatal("another tenant's asset was queued")
	}

	// A change that arrives during the pass writes its own row; the item put
	// back joins it: the scoring change and the earlier place stay.
	items = fx.claimOwn(t, tid)
	if err := fx.scoring.EnqueueAssets(ctx, tid, []shared.ID{aid}, scoring.ReasonControl); err != nil {
		t.Fatal(err)
	}
	if err := fx.scoring.Requeue(ctx, tid, items); err != nil {
		t.Fatal(err)
	}
	if got := fx.queueRow(t, aid); got.change == nil || *got.change != *before.change || !got.at.Equal(before.at) {
		t.Fatalf("joined row %+v, want change and place of %+v", got, before)
	}

	// No place: the back of the queue, due at once.
	items = fx.claimOwn(t, tid)
	items[0].EnqueuedAt = time.Time{}
	if err := fx.scoring.Requeue(ctx, tid, items); err != nil {
		t.Fatal(err)
	}
	if got := fx.queueRow(t, aid); !got.at.After(before.at) {
		t.Fatalf("place %s, want later than %s", got.at, before.at)
	}
}

// A process that dies in the middle of a pass has claimed rows it never puts
// back. The reconcile of the next start queues all of them: the asset whose
// findings a scoring change made stale at once and with that change, the
// asset an event queued (its version is current) after the delay.
func TestPriorityQueue_ProcessDiesInTheMiddle(t *testing.T) {
	fx := newScoringFixture(t)
	ctx := context.Background()
	ruled, evented := fx.newTenant(t), fx.newTenant(t)
	stale := fx.newAsset(t, ruled, "github.com/acme/died-stale")
	moved := fx.newAsset(t, evented, "github.com/acme/died-moved")
	staleID := fx.newFinding(t, ruled, stale, vulnerability.SeverityLow, "died-low")
	fx.newFinding(t, evented, moved, vulnerability.SeverityLow, "died-low-2")
	fx.drain(t, stale, moved)
	fx.addRule(t, ruled, "low", "P1")
	if _, err := fx.db.ExecContext(ctx, `UPDATE assets SET criticality = 'critical' WHERE id = $1`, moved.String()); err != nil {
		t.Fatal(err)
	}
	change := fx.queueRow(t, stale).change
	if change == nil || !fx.queued(t, moved) {
		t.Fatal("the rule and the asset change queued nothing")
	}

	if _, err := fx.scoring.Claim(ctx, 1000, 1000); err != nil { // and the process dies here
		t.Fatal(err)
	}
	if fx.queued(t, stale) || fx.queued(t, moved) {
		t.Fatal("still queued after the claim")
	}

	if _, err := fx.scoring.EnqueueReconcile(ctx, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := fx.queueRow(t, stale); got.at.After(time.Now()) || got.change == nil || *got.change != *change {
		t.Fatalf("stale asset queued as %+v, want due now with change %d", got, *change)
	}
	fx.queueRow(t, moved)
	fx.drain(t, stale)
	if c := fx.row(t, ruled, staleID).class; c != "P1" {
		t.Fatalf("class after the restart = %s, want P1", c)
	}
	_, _ = fx.db.ExecContext(ctx, `DELETE FROM finding_priority_queue WHERE tenant_id = ANY($1::uuid[])`, "{"+ruled.String()+","+evented.String()+"}")
}

// newLargeAsset adds an asset with n open findings, written by one statement
// (one created_at), with the classes of the array in turn.
func (fx scoringFixture) newLargeAsset(t *testing.T, tid shared.ID, name string, n int, classes string) shared.ID {
	t.Helper()
	aid := fx.newAsset(t, tid, "github.com/acme/"+name)
	if _, err := fx.db.ExecContext(context.Background(), `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, priority_class)
		SELECT $1, $2, 'sast', 'semgrep', 'large', (ARRAY['low', 'critical'])[1 + g % 2], $4 || g, 'new', ($5::text[])[1 + g % 2]
		FROM generate_series(1, $3::int) g`, tid.String(), aid.String(), n, name+"-", classes); err != nil {
		t.Fatal(err)
	}
	return aid
}

// pass queues the asset and runs the worker once.
func (fx scoringFixture) pass(t *testing.T, r *reclassify.Reclassifier, tid, aid shared.ID) scoring.QueueResult {
	t.Helper()
	fx.claimOwn(t, tid)
	if err := fx.scoring.EnqueueAssets(context.Background(), tid, []shared.ID{aid}, scoring.ReasonNewFinding); err != nil {
		t.Fatal(err)
	}
	res, err := r.ProcessQueue(context.Background(), 500, 500, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// An asset with more findings than a page holds: every open finding is
// computed. The pass changes classes, so pages ordered by class let findings
// slip from a page not read yet to one already read.
func TestPriorityQueue_EveryFindingOfALargeAssetIsComputed(t *testing.T) {
	fx := newScoringFixture(t)
	tid := fx.newTenant(t)
	fx.addRule(t, tid, "critical", "P0")
	fx.addRule(t, tid, "low", "P3")
	const n = 1300
	aid := fx.newLargeAsset(t, tid, "large", n, "{P0,P3}") // each finding has the other's class
	fx.pass(t, fx.recl, tid, aid)
	var stale, wrong int
	if err := fx.db.QueryRowContext(context.Background(), `SELECT count(*) FILTER (WHERE priority_version IS DISTINCT FROM $2),
			count(*) FILTER (WHERE priority_class <> CASE severity WHEN 'critical' THEN 'P0' ELSE 'P3' END)
		FROM findings WHERE asset_id = $1`, aid.String(), fx.version(t, tid)).Scan(&stale, &wrong); err != nil {
		t.Fatal(err)
	}
	if stale != 0 || wrong != 0 {
		t.Errorf("after one pass %d of %d findings are not computed, %d have the old class", stale, n, wrong)
	}
	if res := fx.pass(t, fx.recl, tid, aid); res.Changed != 0 || res.Checked != n {
		t.Errorf("a second pass checked %d and changed %d findings, want %d and 0", res.Checked, res.Changed, n)
	}
}

// closingClassifier closes the first finding of the first page it sees, as a
// person would while the pass runs.
type closingClassifier struct {
	reclassify.PriorityClassifier
	db     *sql.DB
	closed shared.ID
}

func (c *closingClassifier) EnrichAndClassifyBatch(ctx context.Context, tid shared.ID, fs []*vulnerability.Finding, as map[shared.ID]*asset.Asset) error {
	if c.closed.IsZero() {
		c.closed = fs[0].ID()
		if _, err := c.db.ExecContext(ctx, `UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, c.closed.String()); err != nil {
			return err
		}
	}
	return c.PriorityClassifier.EnrichAndClassifyBatch(ctx, tid, fs, as)
}

// A finding closed between two pages leaves the result set; no other finding
// may move into its place on a page already read.
func TestPriorityQueue_FindingClosedBetweenPages(t *testing.T) {
	fx := newScoringFixture(t)
	tid := fx.newTenant(t)
	fx.addRule(t, tid, "critical", "P0")
	fx.addRule(t, tid, "low", "P3")
	const n = 1300
	aid := fx.newLargeAsset(t, tid, "closed-meanwhile", n, "{P3,P0}") // classes are right: only the closing moves rows
	cls := &closingClassifier{PriorityClassifier: fx.cls, db: fx.db}
	recl := reclassify.NewReclassifier(fx.findings, fx.assets, cls, logger.NewNop())
	recl.SetQueue(fx.scoring, fx.scoring)
	recl.SetWriter(fx.scoring)
	fx.pass(t, recl, tid, aid)
	var open, stale int
	if err := fx.db.QueryRowContext(context.Background(), `SELECT count(*), count(*) FILTER (WHERE priority_version IS DISTINCT FROM $2)
		FROM findings WHERE asset_id = $1 AND status = 'new'`, aid.String(), fx.version(t, tid)).Scan(&open, &stale); err != nil {
		t.Fatal(err)
	}
	if open != n-1 || stale != 0 {
		t.Fatalf("%d of the %d findings still open are not computed, want 0 of %d", stale, open, n-1)
	}
}
