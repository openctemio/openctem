package postgres

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A statement that empties a table, or one that runs with triggers off, marks
// no asset, so it asks for a full recount instead
// (docs/specs/prepared-cve-figures.md, "What marks an asset").

// recountRequested says whether a recount was asked for the tenant after
// since.
func recountRequested(ctx context.Context, t *testing.T, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, tenant shared.ID, since time.Time) bool {
	t.Helper()
	var asked bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM dash_fact_status
		WHERE tenant_id = $1 AND rebuild_requested_at > $2)`, tenant.String(), since).Scan(&asked); err != nil {
		t.Fatalf("read recount request: %v", err)
	}
	return asked
}

func dbNow(ctx context.Context, t *testing.T, db *sql.DB) time.Time {
	t.Helper()
	var now time.Time
	if err := db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now
}

// emptiedFigureTables are the tables whose rows the figures count.
var emptiedFigureTables = []string{"findings", "finding_issue_links", "finding_remediation_keys", "remediation_task_members"}

func TestFigureRecount_AskedWhenATableIsEmptied_DB(t *testing.T) {
	db := openGroupsDB(t)
	owner := testdb.OpenMigrator(t)
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db)

	for _, table := range emptiedFigureTables {
		t.Run(table, func(t *testing.T) {
			since := dbNow(ctx, t, db)
			tx, err := owner.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			// Rolled back: the database is shared with the other tests.
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(ctx, `TRUNCATE `+table+` CASCADE`); err != nil {
				t.Fatalf("truncate: %v", err)
			}
			if !recountRequested(ctx, t, tx, tenant, since) {
				t.Errorf("emptying %s asked for no recount", table)
			}
		})
	}
}

// Every table with a marking trigger asks for a recount when it is emptied,
// or says why it need not.
func TestFigureRecount_EveryMarkedTableIsCovered_DB(t *testing.T) {
	db := openGroupsDB(t)
	ctx := context.Background()
	// Emptying these changes no prepared figure: who may see an asset is read
	// at every request, and assets cannot be emptied without their findings.
	exempt := []string{"asset_group_members", "asset_owners", "assets"}

	rows, err := db.QueryContext(ctx, `
		SELECT c.relname,
		       bool_or(p.proname = 'figures_recount_on_truncate') AS covered
		FROM pg_trigger tg
		JOIN pg_class c ON c.oid = tg.tgrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		JOIN pg_proc p ON p.oid = tg.tgfoid
		WHERE NOT tg.tgisinternal AND tg.tgenabled <> 'D'
		  AND (p.proname ~ '^(dash|cve)_mark' OR p.proname = 'figures_recount_on_truncate')
		GROUP BY c.relname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	covered := map[string]bool{}
	for rows.Next() {
		var table string
		var ok bool
		if err := rows.Scan(&table, &ok); err != nil {
			t.Fatal(err)
		}
		covered[table] = ok
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for table, ok := range covered {
		if !ok && !slices.Contains(exempt, table) {
			t.Errorf("%s marks assets but asks for no recount when it is emptied", table)
		}
	}
	for _, table := range emptiedFigureTables {
		if !covered[table] {
			t.Errorf("%s asks for no recount when it is emptied", table)
		}
	}
}

// The request becomes a run of the organization, also when a run is going on
// or the statement belongs to a transaction older than that run.
func TestFigureRecount_RequestBecomesARun_DB(t *testing.T) {
	db := openGroupsDB(t)
	owner := testdb.OpenMigrator(t)
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db)
	repo := NewDashboardFactsRepository(&DB{DB: db})
	if _, err := db.ExecContext(ctx, `INSERT INTO dash_fact_status (tenant_id, rebuilt_at, reconciled_at)
		VALUES ($1, now(), now())`, tenant.String()); err != nil {
		t.Fatal(err)
	}

	// A transaction that began before the run did.
	tx, err := owner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT now()`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE dash_fact_status
		SET run_kind = 'nightly', run_started_at = clock_timestamp() WHERE tenant_id = $1`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT dash_request_full_recount()`); err != nil {
		t.Fatalf("ask for a recount: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	st, err := repo.Status(ctx, tenant, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Pending {
		t.Fatal("the request is lost behind the run that was going on")
	}
}
