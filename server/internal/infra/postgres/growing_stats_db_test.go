package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// growingStatsDB is an installation nobody has used: one organization, one
// asset, no finding. Autovacuum stays off the import's two tables, so what a
// test sees is what the import itself did.
func growingStatsDB(t *testing.T) (*sql.DB, *FindingRepository, func(batch int)) {
	t.Helper()
	db := testdb.PrivateDatabase(t, "growing_stats", "../../../migrations")
	tenant, asset := shared.NewID(), shared.NewID()
	mustExec(t, db, `ALTER TABLE findings SET (autovacuum_enabled = false)`)
	mustExec(t, db, `ALTER TABLE dash_dirty_assets SET (autovacuum_enabled = false)`)
	mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'first', 'first')`, tenant.String())
	mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'a', 'host')`, asset.String(), tenant.String())
	repo := NewFindingRepository(&DB{DB: db})
	return db, repo, func(batch int) {
		t.Helper()
		const size = 500
		fs := make([]*vulnerability.Finding, 0, size)
		for i := range size {
			f, err := vulnerability.NewFinding(tenant, asset, vulnerability.FindingSourceDAST, "nuclei", vulnerability.SeverityMedium, "m")
			if err != nil {
				t.Fatal(err)
			}
			f.SetFingerprint(fmt.Sprintf("first-%06d", batch*size+i))
			fs = append(fs, f)
		}
		if res, err := repo.CreateBatchWithResult(context.Background(), fs); err != nil || res.Created != size {
			t.Fatalf("batch %d: %+v %v", batch, res, err)
		}
	}
}

// The first import on an empty installation does not read more per batch as
// it goes on. Counted in index entries of findings read, not in seconds: with
// the plan a connection makes on the near-empty table, every stored finding
// reads all findings before it.
func TestFirstImportReadsTheSamePerBatch_DB(t *testing.T) {
	db, _, store := growingStatsDB(t)
	db.SetMaxOpenConns(1) // one connection keeps its plans, as a worker's does
	read := func() (n int64) {
		t.Helper()
		mustExec(t, db, `SELECT pg_stat_force_next_flush()`)
		if err := db.QueryRowContext(context.Background(), `SELECT COALESCE(sum(idx_tup_read), 0) FROM pg_stat_user_indexes WHERE relname = 'findings'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var per []int64
	last := read()
	for batch := range 12 {
		store(batch)
		now := read()
		per, last = append(per, now-last), now
	}
	// From the third batch on the first new statistics are in. Every batch is
	// checked: a connection may plan again by itself later on, so the last one
	// alone says nothing.
	for batch, n := range per[2:] {
		if n > 10*500 {
			t.Errorf("batch %d of 500 findings read %d index entries of findings, want at most 10 per finding", batch+2, n)
			break
		}
	}
	t.Logf("index entries read per batch: %v", per)
}

func growingStatsOutcome(t *testing.T, repo *FindingRepository, want string) {
	t.Helper()
	start := time.Now()
	got, err := repo.growingStats(context.Background())
	if err != nil || got != want {
		t.Errorf("refresh = %q (%v), want %q", got, err, want)
	}
	if took := time.Since(start); took > 2*growingStatsTimeout {
		t.Errorf("the refresh held its caller for %v", took)
	}
}

// When the statistics are refreshed, and when not.
func TestGrowingStatsOutcomes_DB(t *testing.T) {
	db, repo, _ := growingStatsDB(t)
	ctx := context.Background()
	fill := func(from, to int) {
		t.Helper()
		mustExec(t, db, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT a.tenant_id, a.id, 'dast', 'n', 'm', 'high', 'g-' || g, 'new' FROM assets a, generate_series($1::int, $2::int) g`, from, to)
	}
	fill(1, 10)
	growingStatsOutcome(t, repo, "not_needed") // too small to matter
	fill(11, 1000)

	// Someone else holds the table or is refreshing: skipped, not waited for.
	for _, hold := range []string{
		`LOCK TABLE findings IN SHARE UPDATE EXCLUSIVE MODE`,
		`SELECT pg_advisory_xact_lock(hashtextextended('refresh_growing_table_stats', 0))`,
	} {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, hold); err != nil {
			t.Fatal(err)
		}
		growingStatsOutcome(t, repo, "busy")
		_ = tx.Rollback()
	}

	growingStatsOutcome(t, repo, "refreshed")
	growingStatsOutcome(t, repo, "not_needed")
	fill(1001, 2000) // twice as many
	growingStatsOutcome(t, repo, "not_needed")
	fill(2001, 5000)
	growingStatsOutcome(t, repo, "refreshed")

	// An owner that may not analyze the table: said, not hidden.
	role := "gs_" + shared.NewID().String()[:8]
	mustExec(t, db, `CREATE ROLE `+role+` NOLOGIN`)
	t.Cleanup(func() {
		mustExec(t, db, `DROP OWNED BY `+role)
		mustExec(t, db, `DROP ROLE `+role)
	})
	mustExec(t, db, `GRANT USAGE, CREATE ON SCHEMA public TO `+role)
	mustExec(t, db, `ALTER FUNCTION refresh_growing_table_stats() OWNER TO `+role)
	fill(5001, 25000)
	growingStatsOutcome(t, repo, "no_right")
}

// The refresh is a help, never a condition: without it the findings are stored.
func TestGrowingStatsNeverFailTheImport_DB(t *testing.T) {
	db, _, store := growingStatsDB(t)
	mustExec(t, db, `DROP FUNCTION refresh_growing_table_stats()`)
	store(0)
}

// The statistics are looked at once per 250 new findings, however they arrive:
// not for every small report, and not never.
func TestDueForGrowingStats(t *testing.T) {
	r := &FindingRepository{}
	looks := 0
	for range 100 {
		if r.dueForGrowingStats(28) {
			looks++
		}
	}
	if looks != 11 { // every 9th report of 28
		t.Errorf("100 reports of 28 findings: %d looks, want 11", looks)
	}
	if r.dueForGrowingStats(0) {
		t.Error("a report without new findings looks at the statistics")
	}
	if !r.dueForGrowingStats(500) {
		t.Error("a batch of 500 does not look at the statistics")
	}
}

// emptiedGrowingStatsDB is growingStatsDB with findings as it is after most of
// an installation's findings were deleted: recorded as 0 rows, the file at its
// old size, and the last ANALYZE long ago. It opens the private database
// itself: switching triggers off needs its owner's connection.
func emptiedGrowingStatsDB(t *testing.T, rows, width int) (*sql.DB, *FindingRepository, func(batch int)) {
	t.Helper()
	db, repo, store := growingStatsDB(t)
	// Without triggers and cascades: only the table's state matters here.
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	mustExecTx(t, tx, `SET LOCAL session_replication_role = replica`)
	mustExecTx(t, tx, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT a.tenant_id, a.id, 'dast', 'n', repeat(md5(g::text), $2::int), 'high', 'old-' || g, 'new'
		FROM (SELECT tenant_id, id FROM assets LIMIT 1) a, generate_series(1, $1::int) g`, rows, width)
	mustExecTx(t, tx, `DELETE FROM findings`)
	// A connection reports what it wrote at most once a second. Reported now,
	// or a fast run counts these rows as written after the next ANALYZE.
	mustExecTx(t, tx, `SELECT pg_stat_force_next_flush()`)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var written int
	if err := db.QueryRowContext(context.Background(), `SELECT pg_stat_get_mod_since_analyze('findings'::regclass)`).Scan(&written); err != nil {
		t.Fatal(err)
	}
	if written < 2*rows {
		t.Fatalf("%d of %d written rows are reported", written, 2*rows)
	}
	mustExec(t, db, `ANALYZE findings`)
	longAgoAnalyzed(t, db, "findings")
	if tuples, _ := recordedStats(t, db, "findings"); tuples != 0 {
		t.Fatalf("findings is recorded with %v rows, want 0", tuples)
	}
	return db, repo, store
}

// longAgoAnalyzed forgets when the table was last analyzed. The statistics
// themselves stay.
func longAgoAnalyzed(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	mustExec(t, db, `SELECT pg_stat_reset_single_table_counters($1::regclass)`, table)
}

func recordedStats(t *testing.T, db *sql.DB, table string) (tuples float64, megabytes int) {
	t.Helper()
	if err := db.QueryRowContext(context.Background(), `SELECT reltuples, pg_relation_size(oid) >> 20 FROM pg_class WHERE oid = $1::regclass`, table).
		Scan(&tuples, &megabytes); err != nil {
		t.Fatal(err)
	}
	return tuples, megabytes
}

// An import after most findings were deleted does not read all findings for
// each one it stores (docs/specs/import-statistics-empty-table.md, scenario 1).
func TestImportAfterADeleteReadsTheSamePerBatch_DB(t *testing.T) {
	db, _, store := emptiedGrowingStatsDB(t, 9000, 1)
	db.SetMaxOpenConns(1)
	read := func() (n int64) {
		t.Helper()
		mustExec(t, db, `SELECT pg_stat_force_next_flush()`)
		if err := db.QueryRowContext(context.Background(), `SELECT COALESCE(sum(idx_tup_read), 0) FROM pg_stat_user_indexes WHERE relname = 'findings'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var per []int64
	last := read()
	for batch := range 12 {
		store(batch)
		now := read()
		per, last = append(per, now-last), now
	}
	t.Logf("index entries read per batch: %v", per)
	for batch, n := range per[2:] {
		if n > 10*500 {
			t.Fatalf("batch %d of 500 findings read %d index entries of findings, want at most 10 per finding", batch+2, n)
		}
	}
}

// Recorded as empty: refreshed at the next look, and at most once a minute
// while the table really is empty (scenario 3). Good statistics are left alone
// (scenario 7).
func TestGrowingStatsRecordedAsEmpty_DB(t *testing.T) {
	db, repo, store := emptiedGrowingStatsDB(t, 9000, 1)
	growingStatsOutcome(t, repo, "refreshed")
	growingStatsOutcome(t, repo, "not_needed")

	longAgoAnalyzed(t, db, "findings")
	store(0) // looks by itself after 250 new findings
	if tuples, _ := recordedStats(t, db, "findings"); tuples != 500 {
		t.Errorf("after an import of 500 findings the table is recorded with %v rows", tuples)
	}
	longAgoAnalyzed(t, db, "findings")
	growingStatsOutcome(t, repo, "not_needed")
}

// The upper size limit does not apply to a table recorded as empty (scenario 2).
func TestGrowingStatsLargeTableRecordedAsEmpty_DB(t *testing.T) {
	db, repo, store := emptiedGrowingStatsDB(t, 40000, 32) // 1 KB a row
	if _, mb := recordedStats(t, db, "findings"); mb <= 32 {
		t.Fatalf("findings has %d MB, the test needs more than 32", mb)
	}
	store(0)
	if tuples, _ := recordedStats(t, db, "findings"); tuples <= 0 {
		t.Errorf("the large table is still recorded with %v rows after an import", tuples)
	}
	longAgoAnalyzed(t, db, "findings")
	growingStatsOutcome(t, repo, "not_needed")
}

// Within the minute after a look that saw no rows the next one waits for 5,000
// written rows (scenario 3).
func TestGrowingStatsAskAgainAfter5000Rows_DB(t *testing.T) {
	db, repo, _ := emptiedGrowingStatsDB(t, 9000, 1)
	db.SetMaxOpenConns(1)
	growingStatsOutcome(t, repo, "refreshed")
	write := func(from, to int) {
		t.Helper()
		mustExec(t, db, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT a.tenant_id, a.id, 'dast', 'n', 'm', 'high', 'w-' || g, 'new' FROM assets a, generate_series($1::int, $2::int) g`, from, to)
		mustExec(t, db, `SELECT pg_stat_force_next_flush()`)
	}
	write(1, 4000)
	growingStatsOutcome(t, repo, "not_needed")
	write(4001, 5000)
	growingStatsOutcome(t, repo, "refreshed")
	if tuples, _ := recordedStats(t, db, "findings"); tuples != 5000 {
		t.Errorf("the table is recorded with %v rows, want 5000", tuples)
	}
	growingStatsOutcome(t, repo, "not_needed")
}

// A small sample misses a single row in a large table every second time; it is
// found all the same (scenario 2).
func TestGrowingStatsFindsOneRowInALargeTable_DB(t *testing.T) {
	db, repo, _ := emptiedGrowingStatsDB(t, 40000, 32)
	for round := range 8 {
		mustExec(t, db, `DELETE FROM findings`)
		mustExec(t, db, `ANALYZE findings`)
		longAgoAnalyzed(t, db, "findings")
		mustExec(t, db, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT tenant_id, id, 'dast', 'n', 'm', 'high', 'one-' || $1::text, 'new' FROM assets LIMIT 1`, round)
		growingStatsOutcome(t, repo, "refreshed")
		if tuples, _ := recordedStats(t, db, "findings"); tuples <= 0 {
			t.Fatalf("round %d: the table is recorded with %v rows although it has one", round, tuples)
		}
	}
}

// refillDashboardQueue leaves the dashboard's queue as an import finds it:
// analyzed while empty, and full now.
func refillDashboardQueue(t *testing.T, db *sql.DB) {
	t.Helper()
	mustExec(t, db, `INSERT INTO assets (tenant_id, name, asset_type) SELECT id, 'h' || g, 'host' FROM tenants, generate_series(1, 9000) g WHERE slug = 'first'`)
	mustExec(t, db, `DELETE FROM dash_dirty_assets`)
	mustExec(t, db, `VACUUM ANALYZE dash_dirty_assets`)
	longAgoAnalyzed(t, db, "dash_dirty_assets")
	mustExec(t, db, `INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons) SELECT tenant_id, id, 1 FROM assets`)
}

// The dashboard's queue is looked at too (scenario 4).
func TestGrowingStatsDashboardQueue_DB(t *testing.T) {
	db, repo, _ := growingStatsDB(t)
	refillDashboardQueue(t, db)
	growingStatsOutcome(t, repo, "refreshed")
	if tuples, _ := recordedStats(t, db, "dash_dirty_assets"); tuples < 9000 {
		t.Errorf("the queue is recorded with %v rows, want 9001", tuples)
	}
	growingStatsOutcome(t, repo, "not_needed")
}

// The queue is refreshed also while someone holds findings (scenario 6).
func TestGrowingStatsDashboardQueueWhileFindingsIsHeld_DB(t *testing.T) {
	db, repo, _ := emptiedGrowingStatsDB(t, 9000, 1)
	refillDashboardQueue(t, db)
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(context.Background(), `LOCK TABLE findings IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	growingStatsOutcome(t, repo, "refreshed")
	if tuples, _ := recordedStats(t, db, "dash_dirty_assets"); tuples < 9000 {
		t.Errorf("with findings held the queue is recorded with %v rows, want 9001", tuples)
	}
}

// ANALYZE keeps its lock until the transaction ends, so the function refuses
// one that has written something: an import never holds it over a batch
// (scenario 5).
func TestGrowingStatsNeverInAWritingTransaction_DB(t *testing.T) {
	db, _, _ := emptiedGrowingStatsDB(t, 9000, 1)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT tenant_id, id, 'dast', 'n', 'm', 'high', 'in-tx', 'new' FROM assets LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := tx.QueryRowContext(ctx, `SELECT refresh_growing_table_stats()`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "in_transaction" {
		t.Errorf("in a transaction that has written: %q, want in_transaction", got)
	}
}
