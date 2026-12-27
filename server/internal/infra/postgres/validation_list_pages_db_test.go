package postgres

import (
	"context"
	"database/sql"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/simulation"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The console reads these two lists page by page. Rows that share the sort
// value (simulations created in one transaction, two tests of one control)
// have a fixed order, so no row is on two pages and none is on no page.
// Requires DATABASE_URL.
func TestValidationListsPageStably_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	newTenant := func() shared.ID {
		id := shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'pages', $2)`, id.String(), "pages-"+id.String()[24:]); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, id.String()) })
		return id
	}
	tenant, other := newTenant(), newTenant()
	const rows = 25
	seed := func(tid shared.ID, n int) {
		for _, q := range []string{
			`INSERT INTO attack_simulations (id, tenant_id, name, created_at)
			 SELECT gen_random_uuid(), $1, 's' || n, '2026-01-01' FROM generate_series(1, $2::int) n`,
			`INSERT INTO control_tests (id, tenant_id, name, framework, control_id, control_name, category, test_procedure, expected_result, evidence, notes)
			 SELECT gen_random_uuid(), $1, 'c' || n, 'CIS', '1.1', '', '', '', '', '', '' FROM generate_series(1, $2::int) n`,
		} {
			if _, err := db.ExecContext(ctx, q, tid.String(), n); err != nil {
				t.Fatal(err)
			}
		}
	}
	seed(tenant, rows)
	seed(other, 3)

	check := func(t *testing.T, list func(page int) ([]string, int64)) {
		t.Helper()
		var got []string
		for page := 1; page <= 3; page++ {
			ids, total := list(page)
			if total != rows {
				t.Fatalf("total = %d, want %d (the other organization's rows must not count)", total, rows)
			}
			got = append(got, ids...)
		}
		if len(got) != rows || !slices.IsSorted(got) {
			t.Fatalf("rows with the same sort value are not in a fixed order: %d rows, %v", len(got), got)
		}
	}
	t.Run("simulations", func(t *testing.T) {
		repo := NewSimulationRepository(&DB{DB: db})
		check(t, func(page int) (ids []string, total int64) {
			res, err := repo.List(ctx, simulation.SimulationFilter{TenantID: &tenant}, pagination.New(page, 10))
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range res.Data {
				ids = append(ids, s.ID().String())
			}
			return ids, res.Total
		})
	})
	t.Run("control tests", func(t *testing.T) {
		repo := NewControlTestRepository(&DB{DB: db})
		check(t, func(page int) (ids []string, total int64) {
			res, err := repo.List(ctx, simulation.ControlTestFilter{TenantID: &tenant}, pagination.New(page, 10))
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range res.Data {
				ids = append(ids, c.ID().String())
			}
			return ids, res.Total
		})
	})
}
