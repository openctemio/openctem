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
// asset, no finding. Autovacuum stays off findings, so what a test sees is
// what the import itself did.
func growingStatsDB(t *testing.T) (*sql.DB, *FindingRepository, func(batch int)) {
	t.Helper()
	db := testdb.PrivateDatabase(t, "growing_stats", "../../../migrations")
	tenant, asset := shared.NewID(), shared.NewID()
	mustExec(t, db, `ALTER TABLE findings SET (autovacuum_enabled = false)`)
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
