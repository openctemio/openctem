package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// A statement that reads two large tables can compare every row of one with
// every row of the other when the planner has no statistics, as right after a
// large import. atMostRowsRead runs read with statistics and as if the tables
// had never been analyzed, and fails when it reads more rows of tables than
// limit. Both states are made in a transaction that is rolled back, over a
// connection of the superuser: the role of the server may neither ANALYZE nor
// change the statistics.
func atMostRowsRead(ctx context.Context, t *testing.T, limit int, tables []string, read func(tx *sql.Tx) error) {
	t.Helper()
	atMostRowsReadEach(ctx, t, limit, limit, tables, read)
}

// atMostRowsReadEach is atMostRowsRead with a limit for each state: the planner
// picks the narrowest index only when statistics tell it to.
func atMostRowsReadEach(ctx context.Context, t *testing.T, withStatistics, without int, tables []string, read func(tx *sql.Tx) error) {
	t.Helper()
	db, err := sql.Open("postgres", testdb.AdminURL())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, state := range []string{"with statistics", "without statistics"} {
		limit := withStatistics
		if state != "with statistics" {
			limit = without
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				_ = tx.Rollback()
				t.Fatalf("%s: %v", q, err)
			}
		}
		if state == "with statistics" {
			for _, table := range tables {
				exec(`ANALYZE ` + pq.QuoteIdentifier(table))
			}
		} else {
			exec(`UPDATE pg_class SET reltuples = -1, relpages = 0, relallvisible = 0
				WHERE oid = ANY ($1::text[]::regclass[])
				   OR oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = ANY ($1::text[]::regclass[]))`, pq.Array(tables))
			exec(`DELETE FROM pg_statistic WHERE starelid = ANY ($1::text[]::regclass[])`, pq.Array(tables))
		}
		exec(`SET LOCAL statement_timeout = '60s'`) // a pair of nested loops ends here
		// Small test tables would be read whole, and a worker's rows are not
		// counted here.
		exec(`SET LOCAL enable_seqscan = off`)
		exec(`SET LOCAL max_parallel_workers_per_gather = 0`)
		count := func() (n int) {
			t.Helper()
			if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(COALESCE(idx_tup_fetch, 0) + COALESCE(seq_tup_read, 0)), 0)
				FROM pg_stat_xact_user_tables WHERE relid = ANY ($1::text[]::regclass[])`, pq.Array(tables)).Scan(&n); err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
			return n
		}
		before := count()
		if err := read(tx); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		n := count() - before
		_ = tx.Rollback()
		t.Logf("%s: %d rows read", state, n)
		if n > limit {
			t.Errorf("%s: %d rows read, want at most %d", state, n, limit)
		}
	}
}
