package integration

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/reclassify"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Scoring versions (docs/architecture/scoring-versions.md): a scoring change
// recomputes open findings from the change time; closed findings keep the
// values they had when they were closed; every computed value stores the
// version it was computed with, and an older version is stale.

type scoringFixture struct {
	db       *sql.DB
	assets   *postgres.AssetRepository
	findings *postgres.FindingRepository
	scoring  *postgres.ScoringRepository
	recl     *reclassify.Reclassifier
	cls      *finding.PriorityClassificationService
}

func newScoringFixture(t *testing.T) scoringFixture {
	t.Helper()
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping scoring versions DB test")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.Ping(); err != nil {
		testdb.Skipf(t, "database not available: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	pdb := &postgres.DB{DB: db}
	fx := scoringFixture{
		db:       db,
		assets:   postgres.NewAssetRepository(pdb),
		findings: postgres.NewFindingRepository(pdb),
		scoring:  postgres.NewScoringRepository(pdb),
	}
	ti := postgres.NewThreatIntelRepository(pdb)
	cls := finding.NewPriorityClassificationService(fx.findings, fx.assets,
		postgres.NewEPSSAdapter(ti.EPSS().(*postgres.EPSSRepository)),
		postgres.NewKEVAdapter(ti.KEV().(*postgres.KEVRepository)),
		postgres.NewPriorityRuleRepository(pdb), postgres.NewPriorityAuditRepository(pdb), logger.NewNop())
	cls.SetSSVCLookup(postgres.NewSSVCLookup(db))
	fx.cls = cls
	fx.recl = reclassify.NewReclassifier(fx.findings, fx.assets, cls, logger.NewNop())
	fx.recl.SetQueue(fx.scoring, fx.scoring)
	fx.recl.SetWriter(fx.scoring)
	return fx
}

func (fx scoringFixture) newTenant(t *testing.T) shared.ID {
	t.Helper()
	tid := shared.NewID()
	if _, err := fx.db.Exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Scoring versions IT', $2)`,
		tid.String(), "scoring-it-"+strings.ReplaceAll(uuid.NewString()[:13], "-", "")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM findings WHERE tenant_id = $1`,
			`DELETE FROM priority_override_rules WHERE tenant_id = $1`,
			`DELETE FROM assets WHERE tenant_id = $1`,
			`DELETE FROM tenants WHERE id = $1`,
		} {
			_, _ = fx.db.Exec(q, tid.String())
		}
	})
	return tid
}

func (fx scoringFixture) newAsset(t *testing.T, tid shared.ID, name string) shared.ID {
	t.Helper()
	a, err := asset.NewAssetWithTenant(tid, name, asset.AssetTypeRepository, asset.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	_, _, ids, err := fx.assets.UpsertBatch(context.Background(), []*asset.Asset{a})
	if err != nil {
		t.Fatal(err)
	}
	return ids[name]
}

func (fx scoringFixture) newFinding(t *testing.T, tid, aid shared.ID, sev vulnerability.Severity, name string) shared.ID {
	t.Helper()
	f, err := vulnerability.NewFinding(tid, aid, vulnerability.FindingSourceSAST, "semgrep", sev, name)
	if err != nil {
		t.Fatal(err)
	}
	f.SetFingerprint(name + "-" + aid.String()[:8])
	if _, err := fx.findings.CreateBatchWithResult(context.Background(), []*vulnerability.Finding{f}); err != nil {
		t.Fatal(err)
	}
	return f.ID()
}

type findingRow struct {
	status, class string
	version       sql.NullInt64
	deadline      sql.NullTime
}

func (fx scoringFixture) row(t *testing.T, tid, id shared.ID) findingRow {
	t.Helper()
	var r findingRow
	var class sql.NullString
	if err := fx.db.QueryRow(`SELECT status, priority_class, priority_version, sla_deadline FROM findings WHERE tenant_id = $1 AND id = $2`,
		tid.String(), id.String()).Scan(&r.status, &class, &r.version, &r.deadline); err != nil {
		t.Fatal(err)
	}
	r.class = class.String
	return r
}

func (fx scoringFixture) queued(t *testing.T, aid shared.ID) bool {
	t.Helper()
	var n int
	if err := fx.db.QueryRow(`SELECT COUNT(*) FROM finding_priority_queue WHERE asset_id = $1`, aid.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// drain runs the worker until none of the given assets is queued. Other
// tests' rows may share the queue, so it loops a bounded number of times.
func (fx scoringFixture) drain(t *testing.T, ids ...shared.ID) {
	t.Helper()
	for i := 0; i < 200; i++ {
		pending := false
		for _, id := range ids {
			if fx.queued(t, id) {
				pending = true
			}
		}
		if !pending {
			return
		}
		if _, err := fx.recl.ProcessQueue(context.Background(), 500, 500, time.Time{}); err != nil {
			t.Fatalf("process queue: %v", err)
		}
	}
	t.Fatal("finding priority queue did not drain")
}

func (fx scoringFixture) version(t *testing.T, tid shared.ID) int64 {
	t.Helper()
	v, err := fx.scoring.CurrentVersion(context.Background(), tid, scoring.KindFindingPriority)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (fx scoringFixture) addRule(t *testing.T, tid shared.ID, sev, class string) {
	t.Helper()
	if _, err := fx.db.Exec(`INSERT INTO priority_override_rules (tenant_id, name, description, priority_class, conditions, is_active)
		VALUES ($1, $2, '', $3, $4::jsonb, true)`, tid.String(), "it "+sev+" "+class, class,
		fmt.Sprintf(`[{"field":"severity","operator":"eq","value":%q}]`, sev)); err != nil {
		t.Fatal(err)
	}
}

// A priority rule change recomputes the open findings from the change time,
// stamps them with the new version and leaves a closed finding exactly as
// it was when it was closed.
func TestScoringVersions_ForwardOnly_ClosedFindingsFrozen(t *testing.T) {
	fx := newScoringFixture(t)
	tid := fx.newTenant(t)
	aid := fx.newAsset(t, tid, "github.com/acme/scoring-forward")

	openID := fx.newFinding(t, tid, aid, vulnerability.SeverityHigh, "open-high")
	closedID := fx.newFinding(t, tid, aid, vulnerability.SeverityHigh, "closed-high")
	if !fx.queued(t, aid) {
		t.Fatal("a new open finding did not queue its asset")
	}
	fx.drain(t, aid)
	v0 := fx.version(t, tid)
	if got := fx.row(t, tid, openID); !got.version.Valid || got.version.Int64 != v0 {
		t.Fatalf("open finding version = %v, want %d", got.version, v0)
	}

	// Close one finding with a known class and deadline.
	deadline := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	if _, err := fx.db.Exec(`UPDATE findings SET status = 'resolved', resolved_at = now(), priority_class = 'P3',
		sla_deadline = $3 WHERE tenant_id = $1 AND id = $2`, tid.String(), closedID.String(), deadline); err != nil {
		t.Fatal(err)
	}
	before := fx.row(t, tid, closedID)

	// The tenant adds a rule: high → P0.
	fx.addRule(t, tid, "high", "P0")
	v1 := fx.version(t, tid)
	if v1 <= v0 {
		t.Fatalf("rule change did not move the version: %d -> %d", v0, v1)
	}
	if !fx.queued(t, aid) {
		t.Fatal("the rule change did not queue the asset of the open finding")
	}
	fx.drain(t, aid)

	open := fx.row(t, tid, openID)
	if open.class != "P0" || !open.version.Valid || open.version.Int64 != v1 {
		var why string
		_ = fx.db.QueryRow(`SELECT COALESCE(priority_class_reason,'') FROM findings WHERE id = $1`, openID.String()).Scan(&why)
		t.Fatalf("open finding: class=%q version=%v (%s), want P0 at %d", open.class, open.version, why, v1)
	}
	closed := fx.row(t, tid, closedID)
	if closed.class != before.class || closed.version != before.version ||
		!closed.deadline.Valid || !closed.deadline.Time.Equal(before.deadline.Time) {
		t.Fatalf("closed finding changed: before=%+v after=%+v", before, closed)
	}

	// Reopening makes it open again: it is queued and recomputed.
	if _, err := fx.db.Exec(`UPDATE findings SET status = 'confirmed', resolved_at = NULL WHERE tenant_id = $1 AND id = $2`,
		tid.String(), closedID.String()); err != nil {
		t.Fatal(err)
	}
	if !fx.queued(t, aid) {
		t.Fatal("reopen did not queue the asset")
	}
	fx.drain(t, aid)
	if got := fx.row(t, tid, closedID); got.class != "P0" || got.version.Int64 != v1 {
		t.Fatalf("reopened finding: class=%q version=%v, want P0 at %d", got.class, got.version, v1)
	}
}

// The reconcile queues findings with a stale version now and the others
// behind the event-driven rows.
func TestScoringVersions_ReconcileQueuesStaleFirst(t *testing.T) {
	fx := newScoringFixture(t)
	tid := fx.newTenant(t)
	fresh := fx.newAsset(t, tid, "github.com/acme/scoring-fresh")
	stale := fx.newAsset(t, tid, "github.com/acme/scoring-stale")
	fx.newFinding(t, tid, fresh, vulnerability.SeverityLow, "fresh-low")
	staleID := fx.newFinding(t, tid, stale, vulnerability.SeverityLow, "stale-low")
	fx.drain(t, fresh, stale)

	if _, err := fx.db.Exec(`UPDATE findings SET priority_version = 1 WHERE tenant_id = $1 AND id = $2`, tid.String(), staleID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.scoring.EnqueueReconcile(context.Background(), time.Hour); err != nil {
		t.Fatal(err)
	}
	due := func(aid shared.ID) bool {
		var d bool
		if err := fx.db.QueryRow(`SELECT enqueued_at <= now() FROM finding_priority_queue WHERE asset_id = $1`, aid.String()).Scan(&d); err != nil {
			t.Fatalf("asset %s not queued: %v", aid, err)
		}
		return d
	}
	if !due(stale) {
		t.Fatal("the stale asset is not due now")
	}
	if due(fresh) {
		t.Fatal("the fresh asset is due now; want it behind events")
	}
	_, _ = fx.db.Exec(`DELETE FROM finding_priority_queue WHERE tenant_id = $1`, tid.String())
}

// A process running an older model never stamps a version at or past a
// newer platform model, even when tenant changes come after it.
func TestScoringVersions_OlderModelStampsBelowNewerModel(t *testing.T) {
	fx := newScoringFixture(t)
	tid := fx.newTenant(t)
	newer := scoring.PriorityModelVersion + 1000
	var modelRow int64
	if err := fx.db.QueryRow(`INSERT INTO scoring_changes (tenant_id, kind, source, model_version, summary)
		VALUES (NULL, 'finding_priority', 'platform_model', $1, 'it newer model') RETURNING id`, newer).Scan(&modelRow); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = fx.db.Exec(`DELETE FROM scoring_changes WHERE id = $1`, modelRow) })
	fx.addRule(t, tid, "low", "P3") // a tenant change after the newer model

	var old, cur int64
	if err := fx.db.QueryRow(`SELECT scoring_version($1, 'finding_priority', $2), scoring_version($1, 'finding_priority', $3)`,
		tid.String(), scoring.PriorityModelVersion, newer).Scan(&old, &cur); err != nil {
		t.Fatal(err)
	}
	if old >= modelRow {
		t.Fatalf("old model stamps %d, want below the newer model row %d", old, modelRow)
	}
	if cur <= modelRow {
		t.Fatalf("new model stamps %d, want the tenant change after %d", cur, modelRow)
	}
}

// Enqueue ignores another tenant's assets, and a claim serves every tenant
// even when one has a large backlog.
func TestScoringVersions_QueueIsTenantScopedAndFair(t *testing.T) {
	fx := newScoringFixture(t)
	ctx := context.Background()
	ta, tb := fx.newTenant(t), fx.newTenant(t)
	foreign := fx.newAsset(t, tb, "github.com/acme/scoring-foreign")
	_, _ = fx.db.Exec(`DELETE FROM finding_priority_queue WHERE tenant_id = ANY($1::uuid[])`, "{"+ta.String()+","+tb.String()+"}")

	if err := fx.scoring.EnqueueAssets(ctx, ta, []shared.ID{foreign}, scoring.ReasonControl); err != nil {
		t.Fatal(err)
	}
	if fx.queued(t, foreign) {
		t.Fatal("tenant A queued tenant B's asset")
	}

	var backlog []shared.ID
	for i := 0; i < 6; i++ {
		backlog = append(backlog, fx.newAsset(t, ta, fmt.Sprintf("github.com/acme/scoring-a-%d", i)))
	}
	if err := fx.scoring.EnqueueAssets(ctx, ta, backlog, scoring.ReasonControl); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if err := fx.scoring.EnqueueAssets(ctx, tb, []shared.ID{foreign}, scoring.ReasonControl); err != nil {
		t.Fatal(err)
	}
	// Only this test's tenants: other tests may share the queue, so claim
	// generously and look for tenant B among tenant A's backlog.
	items, err := fx.scoring.Claim(ctx, 1000, 2)
	if err != nil {
		t.Fatal(err)
	}
	perTenant := map[shared.ID]int{}
	for _, it := range items {
		perTenant[it.TenantID]++
	}
	if perTenant[ta] != 2 {
		t.Fatalf("tenant A got %d rows in one claim, want the per-tenant cap 2", perTenant[ta])
	}
	if perTenant[tb] != 1 {
		t.Fatalf("tenant B got %d rows, want 1 (not starved by A's backlog)", perTenant[tb])
	}
	_, _ = fx.db.Exec(`DELETE FROM finding_priority_queue WHERE tenant_id = ANY($1::uuid[])`, "{"+ta.String()+","+tb.String()+"}")
}

// Risk scoring settings and the ownership floor record their own kinds and
// queue their own scope; the asset worker stamps the risk version.
func TestScoringVersions_TenantSettingsAndRiskVersion(t *testing.T) {
	fx := newScoringFixture(t)
	ctx := context.Background()
	tid := fx.newTenant(t)
	aid := fx.newAsset(t, tid, "github.com/acme/scoring-risk")
	fx.newFinding(t, tid, aid, vulnerability.SeverityCritical, "risk-crit")
	fx.drain(t, aid)
	_, _ = fx.db.Exec(`DELETE FROM asset_risk_queue WHERE tenant_id = $1`, tid.String())

	count := func(kind string) int {
		var n int
		if err := fx.db.QueryRow(`SELECT COUNT(*) FROM scoring_changes WHERE tenant_id = $1 AND kind = $2`, tid.String(), kind).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := fx.db.Exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{risk_scoring}', '{"preset":"default","risk_levels":{"critical_min":90}}'::jsonb) WHERE id = $1`, tid.String()); err != nil {
		t.Fatal(err)
	}
	if count("asset_risk") != 1 || count("finding_priority") != 0 {
		t.Fatalf("risk settings: asset_risk=%d finding_priority=%d, want 1/0", count("asset_risk"), count("finding_priority"))
	}
	var riskQueued int
	_ = fx.db.QueryRow(`SELECT COUNT(*) FROM asset_risk_queue WHERE asset_id = $1`, aid.String()).Scan(&riskQueued)
	if riskQueued != 1 {
		t.Fatal("risk settings change did not queue the asset for a rescore")
	}
	if _, err := fx.db.Exec(`UPDATE tenants SET settings = jsonb_set(settings, '{risk_scoring,floor_unowned_at_p2}', 'true') WHERE id = $1`, tid.String()); err != nil {
		t.Fatal(err)
	}
	if count("asset_risk") != 1 || count("finding_priority") != 1 {
		t.Fatalf("floor: asset_risk=%d finding_priority=%d, want 1/1", count("asset_risk"), count("finding_priority"))
	}
	if !fx.queued(t, aid) {
		t.Fatal("the floor change did not queue the asset's open findings")
	}

	// The asset worker stamps the version it scored with.
	svc := assetapp.NewAssetService(fx.assets, logger.NewNop())
	svc.SetRiskQueue(postgres.NewAssetRiskQueueRepository(&postgres.DB{DB: fx.db}), fx.assets)
	svc.SetScoringVersions(fx.scoring)
	if err := svc.UpdateRiskScores(ctx, tid, []shared.ID{aid}); err != nil {
		t.Fatal(err)
	}
	want, err := fx.scoring.CurrentVersion(ctx, tid, scoring.KindAssetRisk)
	if err != nil {
		t.Fatal(err)
	}
	var got sql.NullInt64
	if err := fx.db.QueryRow(`SELECT risk_version FROM assets WHERE tenant_id = $1 AND id = $2`, tid.String(), aid.String()).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Valid || got.Int64 != want {
		t.Fatalf("risk_version = %v, want %d", got, want)
	}
	_, _ = fx.db.Exec(`DELETE FROM finding_priority_queue WHERE tenant_id = $1`, tid.String())
	_, _ = fx.db.Exec(`DELETE FROM asset_risk_queue WHERE tenant_id = $1`, tid.String())
}

// The pass writes only its own columns and only while the finding is open:
// a finding closed while the pass ran stays closed and frozen.
func TestScoringVersions_PassNeverRevertsAConcurrentClose(t *testing.T) {
	fx := newScoringFixture(t)
	ctx := context.Background()
	tid := fx.newTenant(t)
	aid := fx.newAsset(t, tid, "github.com/acme/scoring-race")
	fid := fx.newFinding(t, tid, aid, vulnerability.SeverityHigh, "race-high")
	fx.drain(t, aid)

	f, err := fx.findings.GetByID(ctx, tid, fid) // the pass loaded it open
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.db.Exec(`UPDATE findings SET status = 'resolved', resolved_at = now(), priority_class = 'P3'
		WHERE tenant_id = $1 AND id = $2`, tid.String(), fid.String()); err != nil {
		t.Fatal(err)
	}
	f.SetPriorityClassification(vulnerability.PriorityP0, "computed while open")
	n, err := fx.scoring.SavePriorities(ctx, tid, []*vulnerability.Finding{f})
	if err != nil {
		t.Fatal(err)
	}
	got := fx.row(t, tid, fid)
	if n != 0 || got.status != "resolved" || got.class != "P3" {
		t.Fatalf("saved=%d status=%s class=%s, want nothing written to the closed finding", n, got.status, got.class)
	}

	// Another tenant's id is never written.
	other := fx.newTenant(t)
	if n, err := fx.scoring.SavePriorities(ctx, other, []*vulnerability.Finding{f}); err != nil || n != 0 {
		t.Fatalf("cross-tenant save wrote %d rows (err %v)", n, err)
	}
}

// One SavePriorities call writes a whole page in one statement with the
// same rules as the single-row write: a manual class override is kept, a
// closed finding stays frozen, a repeated finding is written once, and
// another tenant's findings are never written.
func TestScoringVersions_SavePrioritiesBatch(t *testing.T) {
	fx := newScoringFixture(t)
	ctx := context.Background()
	tid := fx.newTenant(t)
	aid := fx.newAsset(t, tid, "github.com/acme/scoring-batch")
	var batch []*vulnerability.Finding
	ids := make([]shared.ID, 4)
	for i := range ids {
		ids[i] = fx.newFinding(t, tid, aid, vulnerability.SeverityHigh, "batch-"+string(rune('a'+i)))
	}
	fx.drain(t, aid)
	// ids[2]: a person set P3 by hand; ids[3]: closed after the pass loaded it.
	if _, err := fx.db.Exec(`UPDATE findings SET priority_class = 'P3', priority_class_override = TRUE WHERE id = $1`, ids[2].String()); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		f, err := fx.findings.GetByID(ctx, tid, id)
		if err != nil {
			t.Fatal(err)
		}
		f.SetPriorityClassification(vulnerability.PriorityP0, "batch computed")
		batch = append(batch, f)
	}
	if _, err := fx.db.Exec(`UPDATE findings SET status = 'resolved', resolved_at = now(), priority_class = 'P3' WHERE id = $1`, ids[3].String()); err != nil {
		t.Fatal(err)
	}
	batch = append(batch, batch[0]) // a repeated finding

	n, err := fx.scoring.SavePriorities(ctx, tid, batch)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("saved %d rows, want 3 (the three open findings, the repeat once)", n)
	}
	for i, want := range []string{"P0", "P0", "P3", "P3"} {
		if got := fx.row(t, tid, ids[i]); got.class != want {
			t.Fatalf("finding %d class = %s, want %s", i, got.class, want)
		}
	}
	if got := fx.row(t, tid, ids[3]); got.status != "resolved" {
		t.Fatalf("closed finding status = %s, want resolved", got.status)
	}
	other := fx.newTenant(t)
	if n, err := fx.scoring.SavePriorities(ctx, other, batch); err != nil || n != 0 {
		t.Fatalf("cross-tenant batch wrote %d rows (err %v)", n, err)
	}
}

// newModel registers this build's platform model and returns its change.
func (fx scoringFixture) newModel(t *testing.T) int64 {
	t.Helper()
	if err := fx.scoring.RegisterModels(t.Context()); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := fx.db.QueryRowContext(t.Context(), `SELECT id FROM scoring_changes WHERE kind = 'finding_priority' AND source = 'platform_model' AND model_version = $1`,
		scoring.PriorityModelVersion).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// before makes the findings older than the model and not ranked by it.
func (fx scoringFixture) before(t *testing.T, tid shared.ID, ids ...shared.ID) {
	t.Helper()
	for _, id := range ids {
		if _, err := fx.db.ExecContext(t.Context(), `UPDATE findings SET created_at = now() - interval '60 days', priority_version = 0 WHERE tenant_id = $1 AND id = $2`, tid.String(), id.String()); err != nil {
			t.Fatal(err)
		}
	}
}

// Whatever queued the asset: a finding from before the model that the model
// has not ranked makes the pass part of the change.
func TestScoringModelChange_ClaimMarksOldFindings(t *testing.T) {
	fx := newScoringFixture(t)
	id := fx.newModel(t)
	tid := fx.newTenant(t)
	old, ranked, fresh := fx.newAsset(t, tid, "old"), fx.newAsset(t, tid, "ranked"), fx.newAsset(t, tid, "fresh")
	fOld := fx.newFinding(t, tid, old, vulnerability.SeverityHigh, "old")
	fRanked := fx.newFinding(t, tid, ranked, vulnerability.SeverityHigh, "ranked")
	fx.newFinding(t, tid, fresh, vulnerability.SeverityHigh, "fresh")
	fx.before(t, tid, fOld, fRanked)
	if _, err := fx.db.ExecContext(t.Context(), `UPDATE findings SET priority_version = $2 WHERE id = $1`, fRanked.String(), id); err != nil {
		t.Fatal(err)
	}
	if err := fx.scoring.EnqueueAssets(t.Context(), tid, []shared.ID{old, ranked, fresh}, scoring.ReasonAssetChange); err != nil {
		t.Fatal(err)
	}
	got := map[shared.ID]*scoring.ModelChange{}
	for range 50 {
		items, err := fx.scoring.Claim(t.Context(), 200, 200)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) == 0 {
			break
		}
		for _, it := range items {
			got[it.AssetID] = it.Model
		}
	}
	if got[old] == nil || got[old].ID != id || got[old].At.IsZero() {
		t.Errorf("old finding: %+v, want change %d", got[old], id)
	}
	if got[ranked] != nil || got[fresh] != nil {
		t.Errorf("already ranked %+v, recorded after %+v, want neither", got[ranked], got[fresh])
	}
}

// One summary: it waits for every open finding, not only for the queue, which is
// empty while another worker still holds the last assets.
func TestScoringModelChange_SummaryWaitsForAll(t *testing.T) {
	fx := newScoringFixture(t)
	id := fx.newModel(t)
	tid := fx.newTenant(t)
	a, b := fx.newAsset(t, tid, "a"), fx.newAsset(t, tid, "b")
	fa := fx.newFinding(t, tid, a, vulnerability.SeverityHigh, "a")
	fb := fx.newFinding(t, tid, b, vulnerability.SeverityHigh, "b")
	fx.before(t, tid, fa, fb)
	if _, err := fx.db.ExecContext(t.Context(), `DELETE FROM finding_priority_queue WHERE tenant_id = $1`, tid.String()); err != nil {
		t.Fatal(err)
	}
	sent := func() (out []scoring.ChangeSummary) {
		t.Helper()
		if _, err := fx.scoring.ClaimDrainedSummaries(t.Context(), 500, func(_ context.Context, _ *sql.Tx, s scoring.ChangeSummary) error {
			if s.TenantID == tid {
				out = append(out, s)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	rank := func(f shared.ID) {
		t.Helper()
		if err := fx.scoring.RecordImpact(t.Context(), tid, id, scoring.ChangeImpact{Checked: 1, Changed: 1, Raised: 1, RaisedToP0: 1}); err != nil {
			t.Fatal(err)
		}
		if err := fx.scoring.StampVersion(t.Context(), tid, []shared.ID{f}, id); err != nil {
			t.Fatal(err)
		}
	}
	rank(fa)
	if got := sent(); len(got) != 0 {
		t.Fatalf("sent %+v while a finding waits", got)
	}
	rank(fb)
	if got := sent(); len(got) != 1 || got[0].RaisedToP0 != 2 {
		t.Fatalf("sent %+v, want one with 2 new P0", got)
	}
	// A finding that cannot be ranked holds the summary for an hour, not for ever.
	fx.before(t, tid, fa)
	if err := fx.scoring.RecordImpact(t.Context(), tid, id, scoring.ChangeImpact{Checked: 1, Changed: 1}); err != nil {
		t.Fatal(err)
	}
	if got := sent(); len(got) != 0 {
		t.Fatalf("sent %+v at once", got)
	}
	if _, err := fx.db.ExecContext(t.Context(), `UPDATE scoring_change_impacts SET updated_at = now() - interval '61 minutes' WHERE tenant_id = $1`, tid.String()); err != nil {
		t.Fatal(err)
	}
	if got := sent(); len(got) != 1 {
		t.Fatalf("sent %+v after an hour, want one", got)
	}
}

func TestPriorityQueue_InternetFlagQueuesAsset(t *testing.T) {
	fx := newScoringFixture(t)
	tid := fx.newTenant(t)
	a := fx.newAsset(t, tid, "flag")
	fx.newFinding(t, tid, a, vulnerability.SeverityHigh, "flag")
	for _, step := range []struct {
		value, queued bool
	}{{true, true}, {true, false}, {false, true}} {
		if _, err := fx.db.ExecContext(t.Context(), `DELETE FROM finding_priority_queue WHERE asset_id = $1`, a.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.db.ExecContext(t.Context(), `UPDATE assets SET is_internet_accessible = $2 WHERE id = $1`, a.String(), step.value); err != nil {
			t.Fatal(err)
		}
		if got := fx.queued(t, a); got != step.queued {
			t.Errorf("set to %v: queued %v, want %v", step.value, got, step.queued)
		}
	}
}

// What the last model change did, with the assets behind it: only live ones
// that were reached and are not public, and only those the reader may see.
func TestScoringChangeAssets(t *testing.T) {
	fx := newScoringFixture(t)
	id := fx.newModel(t)
	tid, other := fx.newTenant(t), fx.newTenant(t)
	if c, err := fx.scoring.LastModelChange(t.Context(), tid, nil); err != nil || c != nil {
		t.Fatalf("before any change: %+v, %v", c, err)
	}
	set := func(name, exposure string, reached bool, classes ...string) shared.ID {
		t.Helper()
		a := fx.newAsset(t, tid, name)
		for i, class := range classes {
			f := fx.newFinding(t, tid, a, vulnerability.SeverityHigh, fmt.Sprint(name, i))
			if _, err := fx.db.ExecContext(t.Context(), `UPDATE findings SET priority_class = $2 WHERE id = $1`, f.String(), class); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := fx.db.ExecContext(t.Context(), `UPDATE assets SET exposure = $2, is_internet_accessible = $3 WHERE id = $1`, a.String(), exposure, reached); err != nil {
			t.Fatal(err)
		}
		return a
	}
	p1, p0 := set("late", "private", true, "P1", "P2"), set("urgent", "isolated", true, "P0")
	set("public", "public", true, "P0")
	set("unreached", "private", false, "P0")
	set("clean", "private", true)
	if err := fx.scoring.RecordImpact(t.Context(), tid, id, scoring.ChangeImpact{Checked: 9, Changed: 2, Raised: 2, RaisedToP0: 1}); err != nil {
		t.Fatal(err)
	}
	c, err := fx.scoring.LastModelChange(t.Context(), tid, nil)
	if err != nil || c == nil {
		t.Fatal(c, err)
	}
	if c.ChangeID != id || c.Limited {
		t.Errorf("change %d, limited %v; want %d, false", c.ChangeID, c.Limited, id)
	}
	if c.Finished || c.Raised != 2 || c.RaisedToP0 != 1 || c.AssetsTotal != 2 || len(c.Assets) != 2 ||
		c.Assets[0].ID != p0 || c.Assets[0].Class != "P0" || c.Assets[0].Exposure != "isolated" || c.Assets[1].ID != p1 || c.Assets[1].OpenFindings != 2 {
		t.Errorf("change %+v", c)
	}
	// A pentest finding counts only for who may read it in the findings list.
	if _, err := fx.db.ExecContext(t.Context(), `UPDATE findings SET source = 'pentest' WHERE asset_id = $1`, p0.String()); err != nil {
		t.Fatal(err)
	}
	for admin, want := range map[bool]int{true: 2, false: 1} {
		as := shared.WithFindingViewer(t.Context(), shared.FindingViewer{UserID: shared.NewID(), Admin: admin})
		if c, err := fx.scoring.LastModelChange(as, tid, nil); err != nil || c == nil || c.AssetsTotal != want {
			t.Errorf("administrator %v: %+v, %v; want %d assets", admin, c, err, want)
		}
	}
	narrow := &shared.DataScope{TenantID: tid, UserID: shared.NewID()} // no asset is theirs
	if c, err = fx.scoring.LastModelChange(t.Context(), tid, narrow); err != nil || c == nil || !c.Limited || c.Raised != 2 || c.AssetsTotal != 0 || len(c.Assets) != 0 {
		t.Errorf("a reader without assets gets %+v, %v", c, err)
	}
	if c, err := fx.scoring.LastModelChange(t.Context(), other, nil); err != nil || c != nil {
		t.Errorf("another organization gets %+v, %v", c, err)
	}
}
