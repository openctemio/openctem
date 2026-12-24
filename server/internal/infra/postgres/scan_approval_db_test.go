package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Scan approval requests are tenant-scoped (RFC-073): a request is created
// only for the tenant's own scan; get, list, decide, consume and remind
// never reach another tenant's request; one pending request per scan; the
// target facts read only the tenant's assets.
func TestScanApprovals_TenantScoped_DB(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	tenant := seedScanTriggerTenant(ctx, t, db)
	other := seedScanTriggerTenant(ctx, t, db)
	repo := NewScanApprovalRepository(&DB{DB: db})

	newScan := func(tid shared.ID) shared.ID {
		t.Helper()
		id := shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, targets) VALUES ($1, $2, $3, 'single', 'zap', ARRAY['app.acme.vn'])`,
			id.String(), tid.String(), "approval "+id.String()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	mine, theirs := newScan(tenant), newScan(other)
	def := scangov.Definition{Targets: []string{"app.acme.vn"}, ScanType: "single", ScannerName: "zap", Intensity: "intrusive"}
	ev := scangov.Evaluation{Mode: scangov.ModeOn, Required: true, Approvals: 1, Validity: scangov.ValidityRun,
		Matched: []scangov.MatchedRule{{ID: "r", Name: "Intrusive scans"}}}
	req := scangov.NewRequest(tenant, mine, def, ev, "", "pentest", "CHG-1", true, 14, now)

	if err := repo.Create(ctx, scangov.NewRequest(tenant, theirs, def, ev, "", "x", "", false, 14, now)); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("a request for another tenant's scan: %v, want not found", err)
	}
	if err := repo.Create(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := repo.Create(ctx, scangov.NewRequest(tenant, mine, def, ev, "", "x", "", false, 14, now)); err == nil {
		t.Fatal("a second pending request for the same scan")
	}

	got, err := repo.Get(ctx, tenant, req.ID)
	if err != nil || got.ScanName == "" || got.Digest != def.Digest() || got.Evaluation.Matched[0].Name != "Intrusive scans" || got.Ticket != "CHG-1" {
		t.Fatalf("get: %v %+v", err, got)
	}
	if _, err := repo.Get(ctx, other, req.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant reads the request: %v", err)
	}
	if list, n, _ := repo.List(ctx, scangov.ListFilter{TenantID: other, Limit: 10}); n != 0 || len(list) != 0 {
		t.Fatalf("another tenant lists %d requests", n)
	}
	if list, n, _ := repo.List(ctx, scangov.ListFilter{TenantID: tenant, Statuses: []scangov.Status{scangov.StatusPending}, Limit: 10}); n != 1 || len(list) != 1 {
		t.Fatalf("list pending: %d", n)
	}

	// Reminders: once per interval, never across tenants.
	if ok, _ := repo.MarkReminded(ctx, other, req.ID, now, time.Hour); ok {
		t.Fatal("another tenant reminded")
	}
	if ok, _ := repo.MarkReminded(ctx, tenant, req.ID, now, time.Hour); !ok {
		t.Fatal("first reminder")
	}
	if ok, _ := repo.MarkReminded(ctx, tenant, req.ID, now.Add(time.Minute), time.Hour); ok {
		t.Fatal("second reminder within the hour")
	}

	// A decision is a compare-and-swap on the pending status.
	got.Approvals = append(got.Approvals, scangov.Approval{UserID: shared.NewID().String(), ApprovedAt: now})
	got.Status = scangov.StatusApproved
	foreign := *got
	foreign.TenantID = other
	if ok, _ := repo.Update(ctx, &foreign, scangov.StatusPending); ok {
		t.Fatal("another tenant decided the request")
	}
	if ok, err := repo.Update(ctx, got, scangov.StatusPending); !ok || err != nil {
		t.Fatalf("approve: %v %v", ok, err)
	}
	if ok, _ := repo.Update(ctx, got, scangov.StatusPending); ok {
		t.Fatal("a decided request was decided again")
	}
	if a, _ := repo.ApprovedFor(ctx, tenant, mine, def.Digest()); a == nil || len(a.Approvals) != 1 {
		t.Fatalf("approved for digest: %+v", a)
	}
	if a, _ := repo.ApprovedFor(ctx, other, mine, def.Digest()); a != nil {
		t.Fatal("another tenant sees the approval")
	}
	if ok, _ := repo.Consume(ctx, other, req.ID, now); ok {
		t.Fatal("another tenant consumed the approval")
	}
	if ok, _ := repo.Consume(ctx, tenant, req.ID, now); !ok {
		t.Fatal("consume")
	}
	if ok, _ := repo.Consume(ctx, tenant, req.ID, now); ok {
		t.Fatal("a run-only approval used twice")
	}
	latest, err := repo.LatestByScans(ctx, tenant, []shared.ID{mine, theirs})
	if err != nil || len(latest) != 1 || latest[mine] == nil {
		t.Fatalf("latest by scans: %v %v", err, latest)
	}

	// Target facts: only the tenant's assets count.
	for _, a := range []struct {
		tid  shared.ID
		name string
	}{{tenant, "app.acme.vn"}, {tenant, "db.acme.vn"}, {other, "api.acme.vn"}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status, tags, is_crown_jewel)
			VALUES ($1, $2, $3, 'domain', 'critical', 'active', ARRAY['production'], true)`, shared.NewID().String(), a.tid.String(), a.name); err != nil {
			t.Fatal(err)
		}
	}
	f, err := repo.TargetAssetFacts(ctx, tenant, scangov.TargetRefs{Names: []string{"app.acme.vn"}, WildcardRoots: []string{"acme.vn"}})
	if err != nil || f.Expanded != 1 || f.MaxCriticality != "critical" || !f.CrownJewel || len(f.Tags) != 1 {
		t.Fatalf("facts: %v %+v", err, f)
	}
	if f, _ := repo.TargetAssetFacts(ctx, other, scangov.TargetRefs{WildcardRoots: []string{"other.example"}}); f.Expanded != 0 || f.CrownJewel {
		t.Fatalf("facts of an unrelated root: %+v", f)
	}
}

// The approval rules read each target's effective criticality: an asset whose
// own criticality is low but whose business unit (through its parent) is
// critical counts as critical, the same value finding priority uses. Deleted
// assets are not targets, and another tenant never reads the asset.
func TestScanApprovals_TargetFactsUseEffectiveCriticality_DB(t *testing.T) {
	db := openScanDB(t)
	ctx := context.Background()
	repo := NewScanApprovalRepository(&DB{DB: db})
	tenant := seedScanTriggerTenant(ctx, t, db)
	other := seedScanTriggerTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	low, gone := shared.NewID().String(), shared.NewID().String()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status) VALUES ($1, $2, 'pay.acme.vn', 'domain', 'low', 'active')`, low, tenant.String())
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status, deleted_at) VALUES ($1, $2, 'old.acme.vn', 'domain', 'critical', 'active', now())`, gone, tenant.String())

	f, err := repo.TargetAssetFacts(ctx, tenant, scangov.TargetRefs{Names: []string{"pay.acme.vn", "old.acme.vn"}})
	if err != nil || f.MaxCriticality != "low" {
		t.Fatalf("own criticality, deleted asset ignored: %v %+v", err, f)
	}

	// Another tenant's critical unit raises nothing (a cross-tenant
	// membership is refused by the (tenant, asset) foreign key, and the
	// lookup filters on the tenant).
	exec(`INSERT INTO business_units (id, tenant_id, name, criticality) VALUES ($1, $2, 'Foreign', 'critical')`, shared.NewID().String(), other.String())
	if f, err := repo.TargetAssetFacts(ctx, other, scangov.TargetRefs{Names: []string{"pay.acme.vn"}}); err != nil || f.MaxCriticality != "none" {
		t.Fatalf("another tenant sees the asset: %v %+v", err, f)
	}

	// A child unit under a critical parent raises the asset to critical.
	parent, child := shared.NewID().String(), shared.NewID().String()
	exec(`INSERT INTO business_units (id, tenant_id, name, criticality) VALUES ($1, $2, 'Payments', 'critical')`, parent, tenant.String())
	exec(`INSERT INTO business_units (id, tenant_id, name, criticality, parent_id) VALUES ($1, $2, 'Checkout', 'low', $3)`, child, tenant.String(), parent)
	exec(`INSERT INTO business_unit_assets (id, tenant_id, business_unit_id, asset_id) VALUES ($1, $2, $3, $4)`, shared.NewID().String(), tenant.String(), child, low)
	if f, err := repo.TargetAssetFacts(ctx, tenant, scangov.TargetRefs{Names: []string{"pay.acme.vn"}}); err != nil || f.MaxCriticality != "critical" {
		t.Fatalf("unit-raised asset: %v %+v", err, f)
	}
}

// What the approval rules read about the assets a rule matched.
func TestScanApprovals_FactsOfMatchedAssets_DB(t *testing.T) {
	db := openScanDB(t)
	ctx := context.Background()
	repo := NewScanApprovalRepository(&DB{DB: db})
	tenant, other := seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db)
	asset := func(tn shared.ID, name, crit string) shared.ID {
		t.Helper()
		id := shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status, tags)
			VALUES ($1, $2, $3, 'domain', $4, 'active', ARRAY[$5])`, id.String(), tn.String(), name, crit, "of:"+name); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b, foreign := asset(tenant, "a.example.com", "low"), asset(tenant, "b.example.com", "high"), asset(other, "c.example.org", "critical")
	for name, read := range map[string]func(ids ...shared.ID) (scangov.AssetFacts, error){
		"alone": func(ids ...shared.ID) (scangov.AssetFacts, error) {
			return repo.SelectedAssetFacts(ctx, tenant, ids)
		},
		"with other targets": func(ids ...shared.ID) (scangov.AssetFacts, error) {
			return repo.TargetAssetFacts(ctx, tenant, scangov.TargetRefs{Names: []string{"typed.example.com"}, AssetIDs: ids})
		},
	} {
		f, err := read(a, b, foreign)
		if err != nil || f.Expanded != 2 || len(f.Tags) != 2 || f.MaxCriticality != "high" || f.CrownJewel {
			t.Fatalf("%s: two assets and one of another organization: %+v (%v)", name, f, err)
		}
		if f, err := read(foreign); err != nil || f.Expanded != 0 || f.MaxCriticality != "none" {
			t.Fatalf("%s: only another organization's: %+v (%v)", name, f, err)
		}
	}
}

// newManyAssetsDB is a database of the test's own with one organization and
// 100,000 assets named by an SQL expression of i: removing so many rows again
// takes minutes, and what stays behind changes the plans other tests check. The
// database is dropped when the test ends. The assets come in parts with fresh
// statistics after each: without them the checks of the queue tables read every
// asset for every new row.
func newManyAssetsDB(ctx context.Context, t *testing.T, name, typ string) (*sql.DB, shared.ID) {
	t.Helper()
	db, tenant := testdb.PrivateDatabase(t, "many_assets", "../../../migrations"), shared.NewID()
	mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'many', 'many')`, tenant.String())
	for from, part := 1, 1000; from <= 100000; from, part = from+part, 9900 {
		if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status, tags)
			SELECT gen_random_uuid(), $1, `+name+`, $2, 'low', 'active', ARRAY['t:' || i % 50] FROM generate_series($3::int, $4::int) i`,
			tenant.String(), typ, from, from+part-1); err != nil {
			t.Fatal(err)
		}
		mustExec(t, db, `ANALYZE assets`)
	}
	return db, tenant
}

// removeManyAssets deletes the organization's assets in parts, small enough for
// the statement limit of the application role on a busy machine, then the
// organization, and fails the test if anything is left.
func removeManyAssets(t *testing.T, db *sql.DB, tenant shared.ID) {
	t.Helper()
	ctx := context.Background()
	start, slowest := time.Now(), time.Duration(0)
	for {
		part := time.Now()
		res, err := db.ExecContext(ctx, `DELETE FROM assets WHERE id IN (SELECT id FROM assets WHERE tenant_id = $1 LIMIT 500)`, tenant.String())
		if err != nil {
			t.Errorf("remove the assets: %v", err)
			return
		}
		slowest = max(slowest, time.Since(part))
		if n, err := res.RowsAffected(); err != nil {
			t.Errorf("remove the assets: %v", err)
			return
		} else if n == 0 {
			break
		}
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tenant.String()); err != nil {
		t.Errorf("remove the organization: %v", err)
	}
	var left int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM tenants WHERE id = $1) + (SELECT count(*) FROM assets WHERE tenant_id = $1)
		+ (SELECT count(*) FROM asset_port_queue WHERE tenant_id = $1) + (SELECT count(*) FROM asset_domain_queue WHERE tenant_id = $1)
		+ (SELECT count(*) FROM dash_dirty_assets WHERE tenant_id = $1)`, tenant.String()).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows of the organization left (%v)", left, err)
	}
	t.Logf("removed the assets in %v, the slowest part in %v", time.Since(start), slowest)
}

// Both lists at their limits, half of the names among the matches, in an
// inventory of 100,000 assets.
func TestScanApprovals_FactsAtTheLimits_DB(t *testing.T) {
	ctx := context.Background()
	db, tenant := newManyAssetsDB(ctx, t, `'HOST-' || i || '.example.com'`, "domain")
	repo := NewScanApprovalRepository(&DB{DB: db})
	const limit = 10000
	rows, err := db.QueryContext(ctx, `SELECT id FROM assets WHERE tenant_id = $1 AND substring(name FROM '[0-9]+')::int <= $2`, tenant.String(), limit)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var ids []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	names := make([]string, limit)
	for i := range names {
		names[i] = fmt.Sprintf("host-%d.example.com", limit/2+1+i)
	}
	start := time.Now()
	f, err := repo.TargetAssetFacts(ctx, tenant, scangov.TargetRefs{Names: names, AssetIDs: ids})
	took := time.Since(start)
	t.Logf("read %d matches and %d names in %v", len(ids), len(names), took)
	if err != nil || len(ids) != limit || f.Expanded != limit/2 || len(f.Tags) != 50 {
		t.Fatalf("%d matches: %d counted, %d tags (%v)", len(ids), f.Expanded, len(f.Tags), err)
	}
	if took > 10*time.Second {
		t.Errorf("took %v", took)
	}
	start = time.Now()
	f, err = repo.TargetAssetFacts(ctx, tenant, scangov.TargetRefs{Names: names[:1]})
	t.Logf("read 1 name in %v", time.Since(start))
	if err != nil || f.Expanded != 0 || len(f.Tags) != 1 {
		t.Fatalf("one name: %d counted, %d tags (%v)", f.Expanded, len(f.Tags), err)
	}
	start = time.Now()
	f, err = repo.SelectedAssetFacts(ctx, tenant, ids)
	t.Logf("read %d matches alone in %v", len(ids), time.Since(start))
	if err != nil || f.Expanded != limit {
		t.Fatalf("the matches alone: %d counted (%v)", f.Expanded, err)
	}
}

// A wide range over a large inventory is one bounded read.
func TestScanApprovals_RangeFactsAtTheLimits_DB(t *testing.T) {
	ctx := context.Background()
	db, tenant := newManyAssetsDB(ctx, t, `host('10.0.0.0'::inet + i)`, "ip_address")
	repo := NewScanApprovalRepository(&DB{DB: db})
	for _, c := range []struct{ cidr, criticality string }{{"10.0.0.0/8", "critical"}, {"10.0.0.0/19", "low"}, {"10.200.0.0/16", "none"}} {
		r, _ := ipset.Parse(c.cidr)
		start := time.Now()
		f, err := repo.TargetAssetFacts(ctx, tenant, scangov.TargetRefs{Ranges: []ipset.Range{r}})
		took := time.Since(start)
		t.Logf("read %s in %v", c.cidr, took)
		if err != nil || f.Expanded != 0 || f.MaxCriticality != c.criticality || (len(f.Tags) == 50) != (c.criticality != "none") {
			t.Errorf("%s: %d counted, criticality %s, %d tags (%v), want 0 and %s", c.cidr, f.Expanded, f.MaxCriticality, len(f.Tags), err, c.criticality)
		}
		if took > 10*time.Second {
			t.Errorf("%s took %v", c.cidr, took)
		}
	}
}
