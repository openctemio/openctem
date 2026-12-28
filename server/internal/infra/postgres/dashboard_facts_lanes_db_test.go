package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboardfact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The refresh of the prepared figures (docs/specs/prepared-cve-figures.md):
// several assets at once, and nothing written for an asset whose figures are
// right.

func seedLaneAssets(ctx context.Context, t *testing.T, n int) (*sql.DB, *DashboardFactsRepository, shared.ID) {
	t.Helper()
	db := openGroupsDB(t)
	tenant := seedTestTenant(ctx, t, db)
	assets := make([]shared.ID, n)
	for i := range assets {
		assets[i] = seedOwnedAsset(ctx, t, db, tenant, nil)
	}
	seedFactMatrix(ctx, t, db, tenant, assets, seedFactCampaign(ctx, t, db, tenant))
	return db, NewDashboardFactsRepository(&DB{DB: db}), tenant
}

// A recompute that changes nothing neither locks nor writes a stored row. The
// upsert locked every one, and most of the time of a refresh went there.
func TestDashboardRecompute_UnchangedRowsAreNotTouched_DB(t *testing.T) {
	ctx := context.Background()
	db, repo, tenant := seedLaneAssets(ctx, t, 1)
	drainFacts(ctx, t, repo, tenant)
	const versions = `SELECT count(*), count(*) FILTER (WHERE xmax <> 0), COALESCE(string_agg(ctid::text || xmin::text, ',' ORDER BY ctid), '') FROM `
	type state struct {
		rows, locked int
		versions     string
	}
	read := func(table string) (s state) {
		t.Helper()
		if err := db.QueryRowContext(ctx, versions+table+` WHERE tenant_id = $1`, tenant.String()).Scan(&s.rows, &s.locked, &s.versions); err != nil {
			t.Fatal(err)
		}
		return s
	}
	tables := []string{"dash_asset_state", "dash_asset_day", "dash_asset_rank"}
	before := map[string]state{}
	for _, table := range tables {
		before[table] = read(table)
	}
	mustExec(t, db, `SELECT dash_recompute_asset(tenant_id, id) FROM assets WHERE tenant_id = $1`, tenant.String())
	for _, table := range tables {
		got := read(table)
		if got.rows == 0 {
			t.Fatalf("%s: no rows, the test measures nothing", table)
		}
		if got != before[table] {
			t.Errorf("%s: %d of %d rows locked or written by a recompute that changed nothing", table, got.locked, got.rows)
		}
	}
	// A changed finding still moves its rows.
	mustExec(t, db, `UPDATE findings SET severity = 'critical' WHERE tenant_id = $1 AND severity = 'low'`, tenant.String())
	drainFacts(ctx, t, repo, tenant)
	if d := symmetricDiff(ctx, t, db, factStateSQL, directStateSQL(), tenant.String()); d != 0 {
		t.Errorf("after a change F1 differs from the findings in %d rows", d)
	}
}

// wrongFigures is, for every column of a figures table outside its key, an
// expression that gives another value than the stored one.
func wrongFigures(ctx context.Context, t *testing.T, db *sql.DB, table string) map[string]string {
	t.Helper()
	rows, err := db.QueryContext(ctx, `SELECT a.attname, a.attndims > 0 FROM pg_attribute a
		WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped
		  AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conrelid = a.attrelid AND c.contype = 'p' AND a.attnum = ANY (c.conkey))
		ORDER BY a.attnum`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	wrong := map[string]string{}
	for rows.Next() {
		var column string
		var list bool
		if err := rows.Scan(&column, &list); err != nil {
			t.Fatal(err)
		}
		wrong[column] = column + " + 1"
		if list {
			wrong[column] = "array_replace(" + column + ", 0, 7)"
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return wrong
}

// A row is written only when it differs, so the comparison has to name every
// column that holds a figure. The columns come from the database: one that a
// later migration adds and the comparison forgets keeps its wrong value here.
func TestDashboardRecompute_RepairsEveryFigureColumn_DB(t *testing.T) {
	ctx := context.Background()
	db, repo, tenant := seedLaneAssets(ctx, t, 1)
	drainFacts(ctx, t, repo, tenant)
	// Findings without an asset are stored under the zero id.
	recount := func() {
		t.Helper()
		mustExec(t, db, `SELECT dash_recompute_asset($1, a.id) FROM (SELECT id FROM assets WHERE tenant_id = $1
			UNION ALL SELECT '00000000-0000-0000-0000-000000000000'::uuid) a`, tenant.String())
	}
	for _, table := range []string{"dash_asset_state", "dash_asset_day"} {
		wrong := wrongFigures(ctx, t, db, table)
		if len(wrong) < 2 {
			t.Fatalf("%s: only %d figure columns found, the test measures nothing", table, len(wrong))
		}
		content := func() (s string) {
			t.Helper()
			if err := db.QueryRowContext(ctx, `SELECT md5(string_agg(x::text, '|' ORDER BY x::text)) FROM `+table+` x WHERE tenant_id = $1`,
				tenant.String()).Scan(&s); err != nil {
				t.Fatal(err)
			}
			return s
		}
		right := content()
		for column, value := range wrong {
			mustExec(t, db, `UPDATE `+table+` SET `+column+` = `+value+` WHERE tenant_id = $1`, tenant.String())
			if content() == right {
				t.Fatalf("%s.%s: the wrong value changed nothing", table, column)
			}
			recount()
			if content() != right {
				t.Errorf("%s.%s: a wrong figure stays after a recount", table, column)
				// Put it right for the next column.
				mustExec(t, db, `DELETE FROM `+table+` WHERE tenant_id = $1`, tenant.String())
				recount()
			}
		}
	}
}

// Two recounts of one asset at once: the second waits for the first (the lock
// per asset in dash_recompute_asset) and then sees what it wrote. Without the
// lock the second finds its rows equal to the stored ones, writes nothing, and
// the first leaves the figures of a finding that has changed since.
func TestDashboardRecompute_TwoAtOnceForOneAsset_DB(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, repo, tenant := seedLaneAssets(ctx, t, 1)
	drainFacts(ctx, t, repo, tenant)
	var asset, finding string
	if err := db.QueryRowContext(ctx, `SELECT asset_id, id FROM findings WHERE tenant_id = $1 AND asset_id IS NOT NULL
		AND status = 'new' AND severity = 'critical' AND NOT branch_only AND NOT asset_out_of_scope ORDER BY id LIMIT 1`, tenant.String()).Scan(&asset, &finding); err != nil {
		t.Fatal(err)
	}
	const recount = `SELECT dash_recompute_asset($1, $2)`
	mustExec(t, db, `UPDATE findings SET severity = 'low' WHERE id = $1`, finding)
	first, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback() }()
	var changed int
	if err := first.QueryRowContext(ctx, recount, tenant.String(), asset).Scan(&changed); err != nil || changed == 0 {
		t.Fatalf("the first recount wrote %d rows (%v), the test measures nothing", changed, err)
	}

	mustExec(t, db, `UPDATE findings SET severity = 'critical' WHERE id = $1`, finding)
	second, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	var pid int
	if err := second.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := second.ExecContext(ctx, recount, tenant.String(), asset)
		done <- err
	}()
	finished := false
	for waiting := false; !waiting && !finished; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			finished = true
			t.Error("the second recount did not wait for the first")
		case <-time.After(20 * time.Millisecond):
			if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = $1 AND locktype = 'advisory' AND NOT granted)`, pid).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	if !finished {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if d := symmetricDiff(ctx, t, db, factStateSQL, directStateSQL(), tenant.String()); d != 0 {
		t.Errorf("after both recounts F1 differs from the findings in %d rows", d)
	}
}

// Two lanes never take the same asset, and together they take every asset.
func TestDashboardFacts_LanesDivideTheAssets_DB(t *testing.T) {
	ctx := context.Background()
	db, repo, tenant := seedLaneAssets(ctx, t, 12)
	left := func() int {
		return factCount(ctx, t, db, `SELECT count(DISTINCT asset_id) FROM dash_dirty_assets WHERE tenant_id = $1`, tenant.String())
	}
	total, taken, busy := left(), 0, 0
	for lane := range 4 {
		before := left()
		b, err := repo.ProcessDirty(ctx, tenant, dashboardfact.DirtyClaim{Limit: 500, Lane: lane, Lanes: 4}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if gone := before - left(); gone != b.Assets || b.More {
			t.Errorf("lane %d: %d assets done, %d gone from the queue, more %v", lane, b.Assets, gone, b.More)
		}
		if b.Assets > 0 {
			busy++
		}
		taken += b.Assets
	}
	if taken != total || left() != 0 || busy < 2 {
		t.Errorf("%d of %d assets done by %d lanes, %d left", taken, total, busy, left())
	}
	if d := symmetricDiff(ctx, t, db, factStateSQL, directStateSQL(), tenant.String()); d != 0 {
		t.Errorf("F1 differs from the findings in %d rows", d)
	}
	for _, c := range []dashboardfact.DirtyClaim{{Limit: 1, Lane: 4, Lanes: 4}, {Limit: 1, Lane: -1, Lanes: 4}} {
		if _, err := repo.ProcessDirty(ctx, tenant, c, time.Minute); err == nil {
			t.Errorf("lane %d of %d was accepted", c.Lane, c.Lanes)
		}
	}
}

// A claim whose time is over keeps what it did and leaves the marks of the
// rest; before, it was rolled back whole.
func TestDashboardFacts_ClaimKeepsWhatItDid_DB(t *testing.T) {
	ctx := context.Background()
	db, _, tenant := seedLaneAssets(ctx, t, 3)
	queue := func() int {
		return factCount(ctx, t, db, `SELECT count(DISTINCT asset_id) FROM dash_dirty_assets WHERE tenant_id = $1`, tenant.String())
	}
	for want := queue() - 1; want >= 0; want-- {
		var assets int
		var more bool
		if err := db.QueryRowContext(ctx, `SELECT assets, more FROM dash_process_dirty($1, 500, 0, 1, interval '0')`,
			tenant.String()).Scan(&assets, &more); err != nil {
			t.Fatal(err)
		}
		if got := queue(); assets != 1 || got != want || more != (want > 0) {
			t.Fatalf("%d assets done, %d left, more %v; want 1, %d, %v", assets, got, more, want, want > 0)
		}
	}
	if d := symmetricDiff(ctx, t, db, factStateSQL, directStateSQL(), tenant.String()); d != 0 {
		t.Errorf("F1 differs from the findings in %d rows", d)
	}
}

// The asset to park is the one of the lane that stopped.
func TestDashboardFacts_OldestDirtyAssetOfTheLane_DB(t *testing.T) {
	ctx := context.Background()
	_, repo, tenant := seedLaneAssets(ctx, t, 12)
	for lane := range 4 {
		c := dashboardfact.DirtyClaim{Limit: 1, Lane: lane, Lanes: 4}
		asset, ok, err := repo.OldestDirtyAsset(ctx, tenant, c)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue
		}
		if p, ok, err := repo.ParkDirty(ctx, tenant, asset, dashboardfact.BoundStatementTimeout); err != nil || !ok || p.AssetID != asset {
			t.Fatalf("lane %d: parked %s (%v, %v), want %s", lane, p.AssetID, ok, err, asset)
		}
		if next, ok, err := repo.OldestDirtyAsset(ctx, tenant, c); err != nil || (ok && next == asset) {
			t.Errorf("lane %d still offers the parked asset (%v)", lane, err)
		}
	}
}

// The mark of the findings without an asset (DashboardNoAssetID) is a mark
// like any other: when its claim stops, it is the one that is parked, not an
// older mark of another lane, and its retry processes it.
func TestDashboardFacts_ParkTheMarkWithoutAnAsset_DB(t *testing.T) {
	ctx := context.Background()
	db, repo, tenant := seedLaneAssets(ctx, t, 12)
	drainFacts(ctx, t, repo, tenant)
	const lane = `(hashtextextended($1::uuid::text, 0) & 1073741823) % 4`
	var none int
	if err := db.QueryRowContext(ctx, `SELECT `+lane, DashboardNoAssetID.String()).Scan(&none); err != nil {
		t.Fatal(err)
	}
	var older string
	if err := db.QueryRowContext(ctx, `SELECT a.id FROM assets a WHERE a.tenant_id = $1
		AND (hashtextextended(a.id::text, 0) & 1073741823) % 4 <> $2 LIMIT 1`, tenant.String(), none).Scan(&older); err != nil {
		t.Fatalf("an asset of another lane: %v", err)
	}
	for _, asset := range []string{older, DashboardNoAssetID.String()} {
		mustExec(t, db, `INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons) VALUES ($1, $2, 1)`, tenant.String(), asset)
	}

	c := dashboardfact.DirtyClaim{Limit: 1, Lane: none, Lanes: 4}
	asset, ok, err := repo.OldestDirtyAsset(ctx, tenant, c)
	if err != nil || !ok || asset != DashboardNoAssetID {
		t.Fatalf("lane %d offers %s (%v, %v), want the mark without an asset", none, asset, ok, err)
	}
	p, ok, err := repo.ParkDirty(ctx, tenant, asset, dashboardfact.BoundStatementTimeout)
	if err != nil || !ok || p.AssetID != DashboardNoAssetID {
		t.Errorf("parked %s (%v, %v), want the mark without an asset; the older one is %s", p.AssetID, ok, err, older)
	}
	if next, ok, err := repo.OldestDirtyAsset(ctx, tenant, c); err != nil || ok {
		t.Errorf("lane %d still offers %s (%v)", none, next, err)
	}
	var others int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM dash_dirty_parked WHERE tenant_id = $1 AND asset_id <> $2`,
		tenant.String(), DashboardNoAssetID.String()).Scan(&others); err != nil || others != 0 {
		t.Errorf("%d other assets parked (%v)", others, err)
	}

	if n, err := repo.ProcessParked(ctx, tenant, DashboardNoAssetID, 3*time.Second); err != nil || n != 1 {
		t.Errorf("the retry processed %d marks (%v), want 1", n, err)
	}
	var left int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM dash_dirty_parked WHERE tenant_id = $1 AND asset_id = $2)
		+ (SELECT count(*) FROM dash_dirty_assets WHERE tenant_id = $1 AND asset_id = $2)`,
		tenant.String(), DashboardNoAssetID.String()).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows of it left after the retry (%v)", left, err)
	}
}
