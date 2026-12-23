package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// The API's role owns no table, so its own ANALYZE only warns. It can refresh
// the statistics of a growing import through the owner's function; the
// console's role cannot.
func TestGrowingStats_LeastPrivilegeRoles(t *testing.T) {
	db := bootstrapSplitRoles(t)
	ctx := context.Background()
	tenant, asset := uuid.NewString(), uuid.NewString()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO tenants (id, name, slug) VALUES ($1, 'first', 'first')`, []any{tenant}},
		{`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'a', 'host')`, []any{asset, tenant}},
		{`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT $1, $2, 'dast', 'n', 'm', 'high', 'g-' || g, 'new' FROM generate_series(1, 2000) g`, []any{tenant, asset}},
		{`ANALYZE findings`, nil}, // as the API's role: a warning and nothing else
	} {
		if _, err := db.app.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	known := func() (n int) {
		t.Helper()
		if err := db.app.QueryRowContext(ctx, `SELECT reltuples::int FROM pg_class WHERE oid = 'findings'::regclass`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := known(); n > 0 {
		t.Skipf("autovacuum was faster: %d rows known", n)
	}
	var outcome string
	if err := db.app.QueryRowContext(ctx, `SELECT refresh_growing_table_stats()`).Scan(&outcome); err != nil || outcome != "refreshed" {
		t.Fatalf("refresh as the API's role: %q %v", outcome, err)
	}
	if n := known(); n != 2000 {
		t.Errorf("rows known after the refresh: %d, want 2000", n)
	}
	var pqErr *pq.Error
	if err := db.console.QueryRowContext(ctx, `SELECT refresh_growing_table_stats()`).Scan(&outcome); !errors.As(err, &pqErr) || pqErr.Code != "42501" {
		t.Errorf("console role ran the refresh: %q %v (want 42501)", outcome, err)
	}
}
