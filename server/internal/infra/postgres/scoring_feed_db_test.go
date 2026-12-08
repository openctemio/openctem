package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Feed exploitation evidence on findings (CISA SSVC): the intel sweep queues
// only the open findings whose stored value differs from vuln_ssvc, each on
// its own tenant's queue row; the worker's write is tenant-scoped; the
// stored value survives a re-sighting; the lookup tells baseline values from
// later ones. Requires DATABASE_URL.
func TestFeedExploitation_DB(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	sfx := strings.ToUpper(strings.ReplaceAll(uuid.NewString()[:8], "-", ""))
	cveX, cveY := "CVE-2096-"+sfx+"1", "CVE-2096-"+sfx+"2"
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM vuln_ssvc WHERE cve_id LIKE $1`, "CVE-2096-"+sfx+"%") })

	assets := NewAssetRepository(pdb)
	findings := NewFindingRepository(pdb)
	scoring := NewScoringRepository(pdb)
	ta, tb := seedBatchTenant(t, db), seedBatchTenant(t, db)
	t.Cleanup(func() {
		for _, tid := range []shared.ID{ta, tb} {
			_, _ = db.ExecContext(ctx, `DELETE FROM finding_priority_queue WHERE tenant_id = $1`, tid.String())
			_, _ = db.ExecContext(ctx, `DELETE FROM findings WHERE tenant_id = $1`, tid.String())
			_, _ = db.ExecContext(ctx, `DELETE FROM assets WHERE tenant_id = $1`, tid.String())
		}
	})
	newAsset := func(tid shared.ID, name string) shared.ID {
		t.Helper()
		a, err := asset.NewAssetWithTenant(tid, name, asset.AssetTypeRepository, asset.CriticalityMedium)
		if err != nil {
			t.Fatal(err)
		}
		_, _, ids, err := assets.UpsertBatch(ctx, []*asset.Asset{a})
		if err != nil {
			t.Fatal(err)
		}
		return ids[name]
	}
	newFinding := func(tid, aid shared.ID, name, cve, status string) *vulnerability.Finding {
		t.Helper()
		f, err := vulnerability.NewFinding(tid, aid, vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, name)
		if err != nil {
			t.Fatal(err)
		}
		f.SetFingerprint(name + "-" + aid.String()[:8])
		if err := f.SetClassification(cve, nil, "", nil, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := findings.CreateBatchWithResult(ctx, []*vulnerability.Finding{f}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE findings SET status = $3 WHERE tenant_id = $1 AND id = $2`, tid.String(), f.ID().String(), status); err != nil {
			t.Fatal(err)
		}
		return f
	}
	low := strings.ToLower(sfx)
	aA := newAsset(ta, "github.com/acme/feed-a-"+low)
	aClosed := newAsset(ta, "github.com/acme/feed-closed-"+low)
	aOther := newAsset(ta, "github.com/acme/feed-other-cve-"+low)
	aB := newAsset(tb, "github.com/acme/feed-b-"+low)
	fA := newFinding(ta, aA, "feed-a", cveX, "new")
	newFinding(ta, aClosed, "feed-closed", cveX, "resolved")
	newFinding(ta, aOther, "feed-other", cveY, "new")
	fB := newFinding(tb, aB, "feed-b", cveX, "new")
	clearQueue := func() {
		t.Helper()
		if _, err := db.ExecContext(ctx, `DELETE FROM finding_priority_queue WHERE tenant_id = ANY($1::uuid[])`,
			"{"+ta.String()+","+tb.String()+"}"); err != nil {
			t.Fatal(err)
		}
	}
	queuedTenant := func(aid shared.ID) string {
		t.Helper()
		var tid string
		err := db.QueryRowContext(ctx, `SELECT tenant_id FROM finding_priority_queue WHERE asset_id = $1`, aid.String()).Scan(&tid)
		if err == sql.ErrNoRows { //nolint:errorlint // database/sql returns the sentinel itself
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return tid
	}
	clearQueue()

	// No feed value anywhere: nothing to queue.
	if _, err := scoring.EnqueueIntelChanges(ctx); err != nil {
		t.Fatal(err)
	}
	for _, aid := range []shared.ID{aA, aClosed, aOther, aB} {
		if queuedTenant(aid) != "" {
			t.Fatalf("asset %s queued with no feed value", aid)
		}
	}

	// The feed says CVE X is exploited: both tenants' open findings of X are
	// queued, each on its own tenant; the closed one and CVE Y are not.
	updated := time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
	if _, err := db.ExecContext(ctx, `INSERT INTO vuln_ssvc (cve_id, exploitation, updated_at) VALUES ($1, 'active', $2)`, cveX, updated); err != nil {
		t.Fatal(err)
	}
	if _, err := scoring.EnqueueIntelChanges(ctx); err != nil {
		t.Fatal(err)
	}
	for aid, want := range map[shared.ID]string{aA: ta.String(), aB: tb.String(), aClosed: "", aOther: ""} {
		if got := queuedTenant(aid); got != want {
			t.Errorf("asset %s queued for tenant %q, want %q", aid, got, want)
		}
	}
	clearQueue()

	// The worker's write is tenant-scoped: tenant A's pass cannot write
	// tenant B's finding.
	fB.SetExploitFeed(vulnerability.ExploitFeed{Exploitation: "active", Source: vulnerability.ExploitFeedSourceCISASSVC, At: &updated})
	if n, err := scoring.SavePriorities(ctx, ta, []*vulnerability.Finding{fB}); err != nil || n != 0 {
		t.Fatalf("tenant A wrote tenant B's finding: n=%d err=%v", n, err)
	}
	fA.SetExploitFeed(vulnerability.ExploitFeed{Exploitation: "active", Source: vulnerability.ExploitFeedSourceCISASSVC, At: &updated})
	if n, err := scoring.SavePriorities(ctx, ta, []*vulnerability.Finding{fA}); err != nil || n != 1 {
		t.Fatalf("save: n=%d err=%v", n, err)
	}
	got, err := findings.GetByID(ctx, ta, fA.ID())
	if err != nil {
		t.Fatal(err)
	}
	if e := got.ExploitFeed(); e.Exploitation != "active" || e.Source != vulnerability.ExploitFeedSourceCISASSVC || e.At == nil || !e.At.Equal(updated) {
		t.Fatalf("stored feed value %+v", e)
	}
	var stored sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT exploit_feed FROM findings WHERE tenant_id = $1 AND id = $2`, tb.String(), fB.ID().String()).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored.Valid {
		t.Fatalf("tenant B's finding was written: %q", stored.String)
	}

	// In sync: tenant A's finding is not queued again (no churn); tenant B's
	// still differs and is.
	if _, err := scoring.EnqueueIntelChanges(ctx); err != nil {
		t.Fatal(err)
	}
	if queuedTenant(aA) != "" || queuedTenant(aB) != tb.String() {
		t.Fatalf("after the write: A queued %q, B queued %q", queuedTenant(aA), queuedTenant(aB))
	}
	clearQueue()

	// A re-dated but unchanged value queues nothing.
	if _, err := db.ExecContext(ctx, `UPDATE vuln_ssvc SET updated_at = updated_at + interval '1 day' WHERE cve_id = $1`, cveX); err != nil {
		t.Fatal(err)
	}
	if _, err := scoring.EnqueueIntelChanges(ctx); err != nil {
		t.Fatal(err)
	}
	if queuedTenant(aA) != "" {
		t.Fatal("a re-dated value queued the asset")
	}

	// A re-sighting without a feed value keeps the stored one.
	resight, err := vulnerability.NewFinding(ta, aA, vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, "feed-a")
	if err != nil {
		t.Fatal(err)
	}
	resight.SetFingerprint(fA.Fingerprint())
	if err := resight.SetClassification(cveX, nil, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := findings.CreateBatchWithResult(ctx, []*vulnerability.Finding{resight}); err != nil {
		t.Fatal(err)
	}
	if got, err = findings.GetByID(ctx, ta, fA.ID()); err != nil {
		t.Fatal(err)
	}
	if e := got.ExploitFeed(); e.Exploitation != "active" || e.At == nil || !e.At.Equal(updated) {
		t.Fatalf("re-sighting lost the feed value: %+v", e)
	}

	// The feed drops the CVE: the stored value now differs and is queued.
	if _, err := db.ExecContext(ctx, `DELETE FROM vuln_ssvc WHERE cve_id = $1`, cveX); err != nil {
		t.Fatal(err)
	}
	if _, err := scoring.EnqueueIntelChanges(ctx); err != nil {
		t.Fatal(err)
	}
	if queuedTenant(aA) != ta.String() {
		t.Fatal("a value the feed dropped was not queued")
	}
}

// The lookup marks a value baseline when its row has not changed since the
// stream's first apply.
func TestSSVCLookup_Baseline_DB(t *testing.T) {
	db, _ := openBatchDedupDB(t)
	ctx := context.Background()
	sfx := strings.ToUpper(strings.ReplaceAll(uuid.NewString()[:8], "-", ""))
	old, later := "CVE-2096-"+sfx+"7", "CVE-2096-"+sfx+"8"
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM vuln_ssvc WHERE cve_id LIKE $1`, "CVE-2096-"+sfx+"%") })

	res, err := db.ExecContext(ctx, `INSERT INTO vuln_ssvc_state (singleton, as_of, sequence, records, first_applied_at)
		VALUES (true, now(), 1, 0, now()) ON CONFLICT (singleton) DO NOTHING`)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM vuln_ssvc_state`) })
	}
	var first time.Time
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(first_applied_at, applied_at) FROM vuln_ssvc_state`).Scan(&first); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO vuln_ssvc (cve_id, exploitation, updated_at, synced_at) VALUES
		($1, 'poc', now(), $3::timestamptz - interval '1 minute'), ($2, 'active', now(), $3::timestamptz + interval '1 minute')`,
		old, later, first); err != nil {
		t.Fatal(err)
	}
	m, err := NewSSVCLookup(db).GetByCVEIDs(ctx, []string{old, later, "CVE-2096-" + sfx + "9"})
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 2 || m[old].Exploitation != "poc" || m[later].Exploitation != "active" {
		t.Fatalf("lookup %+v", m)
	}
	if !m[old].Baseline || m[later].Baseline {
		t.Fatalf("baseline flags: old=%v later=%v", m[old].Baseline, m[later].Baseline)
	}
}
