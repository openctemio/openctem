package postgres

import (
	"context"
	"math"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// Every update of a finding sets updated_at (trigger_findings_updated_at), and
// an update that changes an indexed column is never a heap-only (HOT) update:
// an index on findings that reads updated_at makes every write to findings
// insert into all of its indexes (migration findings_drop_fix_applied_index).
// Sort findings by updated_at in memory after an indexed filter instead.
func TestFindingsNoIndexReadsUpdatedAt_DB(t *testing.T) {
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "findings_hot_index", dir)
	v := testdb.MigrationVersion(t, dir, "findings_drop_fix_applied_index")

	indexes := func() []string {
		t.Helper()
		rows, err := db.QueryContext(context.Background(), `
			SELECT i.relname
			FROM pg_index x
			JOIN pg_class i ON i.oid = x.indexrelid
			JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attname = 'updated_at'
			WHERE x.indrelid = 'public.findings'::regclass
			  AND (a.attnum = ANY (x.indkey)
			       OR pg_get_expr(x.indexprs, x.indrelid) ~ '\mupdated_at\M'
			       OR pg_get_expr(x.indpred, x.indrelid) ~ '\mupdated_at\M')
			ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := indexes(); len(got) != 0 {
		t.Fatalf("after up: indexes on findings reading updated_at: %v", got)
	}
	testdb.Migrate(t, db, dir, v, math.MaxInt, true)
	if got := indexes(); len(got) != 1 || got[0] != "idx_findings_fix_applied" {
		t.Fatalf("after down: want idx_findings_fix_applied back, got %v", got)
	}
	testdb.Migrate(t, db, dir, v, math.MaxInt, false)
	if got := indexes(); len(got) != 0 {
		t.Fatalf("after up again: indexes on findings reading updated_at: %v", got)
	}
}
