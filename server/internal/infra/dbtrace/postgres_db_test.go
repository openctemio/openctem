package dbtrace_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/dbtrace"
	"github.com/openctemio/openctem/server/internal/testdb"
)

// The wrapper keeps what the code base uses of lib/pq: transactions, prepared
// statements, COPY, column types and arrays.
func TestWrappedPostgres(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := dbtrace.Open(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx, stats := dbtrace.WithStats(context.Background(), "req")

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE dbtrace_t (v int)`); err != nil {
		t.Fatal(err)
	}
	copyRows(ctx, t, tx, 3)
	var got []int64
	if err := tx.QueryRowContext(ctx, `SELECT array_agg(v ORDER BY v) FROM dbtrace_t WHERE v = ANY($1)`,
		pq.Array([]int{0, 2})).Scan(pq.Array(&got)); err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
	if typ := columnType(ctx, t, tx, `SELECT v::bigint FROM dbtrace_t`); typ != "INT8" {
		t.Fatalf("column type %q", typ)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// CREATE, COPY (once), two SELECTs.
	if stats.Calls() != 4 || stats.Duration() <= 0 {
		t.Errorf("calls=%d duration=%s", stats.Calls(), stats.Duration())
	}
}

func copyRows(ctx context.Context, t *testing.T, tx *sql.Tx, n int) {
	t.Helper()
	st, err := tx.PrepareContext(ctx, `COPY dbtrace_t (v) FROM STDIN`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	for i := range n {
		if _, err := st.ExecContext(ctx, i); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.ExecContext(ctx); err != nil {
		t.Fatal(err)
	}
}

func columnType(ctx context.Context, t *testing.T, tx *sql.Tx, query string) string {
	t.Helper()
	rs, err := tx.QueryContext(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Close() }()
	types, err := rs.ColumnTypes()
	if err != nil {
		t.Fatal(err)
	}
	for rs.Next() {
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	return types[0].DatabaseTypeName()
}

// Cost of the wrapper against a real server, on the cheapest statement.
func BenchmarkPostgres(b *testing.B) {
	url := testdb.URL()
	if url == "" {
		b.Skip("DATABASE_URL not set")
	}
	plain, err := sql.Open("postgres", url)
	if err != nil {
		b.Fatal(err)
	}
	wrapped, err := dbtrace.Open(url, nil)
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct {
		name string
		db   *sql.DB
	}{{"driver", plain}, {"wrapped", wrapped}} {
		b.Run(c.name, func(b *testing.B) {
			ctx, _ := dbtrace.WithStats(context.Background(), "req")
			var v int
			for b.Loop() {
				if err := c.db.QueryRowContext(ctx, `SELECT 1`).Scan(&v); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
