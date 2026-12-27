package postgres

import (
	"context"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The capped counts per practice read the matching findings once, not once
// per practice: a filter no index serves would read the whole organization
// for every practice (docs/specs/findings-list-count.md, R8). Counted in rows
// fetched from the findings table, not in seconds.
func TestFindingFacetsCapped_FewMatchesAreReadOnce_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "facets_capped", "../../../migrations")
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	tenant, user := shared.NewID(), shared.NewID()
	const findings = 3000
	mustExec(t, db, `ALTER TABLE findings SET (autovacuum_enabled = false)`)
	mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'mine', 'mine')`, tenant.String())
	mustExec(t, db, `INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, 'host', 'host')`, tenant.String())
	mustExec(t, db, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, practice, practice_reason, updated_at)
		SELECT tenant_id, id, 'va', 'n', 'm', 'high', 'f-' || g, 'new', CASE WHEN g % 10 = 0 THEN 'aspm' ELSE 'infra' END, 'test', CASE WHEN g % 100 = 0 THEN now() ELSE now() - interval '90 days' END
		FROM assets, generate_series(1, $1::int) g`, findings)
	mustExec(t, db, `VACUUM (ANALYZE) findings`)

	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: user, IsAdmin: true,
		Scope: &shared.DataScope{TenantID: tenant, UserID: user, Unrestricted: true}})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := filterspec.ParseValues(url.Values{"updated_at_gte": {time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)}}, vulnerability.FindingFields, filterspec.Options{})
	if err != nil {
		t.Fatal(err)
	}
	facets := []*filterspec.Spec{{}}
	for _, p := range vulnerability.AllPractices() {
		facets = append(facets, &filterspec.Spec{Root: &filterspec.Node{Leaf: &filterspec.Leaf{Field: "practice", Op: filterspec.OpIn, Values: []any{p.String()}}}})
	}
	where, preds, err := filterspec.CompileFacets(vulnerability.WithFindingDefaults(spec), facets, vulnerability.FindingFields, actor)
	if err != nil {
		t.Fatal(err)
	}
	rowsRead := func() (n int64) {
		t.Helper()
		mustExec(t, db, `SELECT pg_stat_force_next_flush()`)
		if err := db.QueryRowContext(ctx, `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_user_tables WHERE relname = 'findings'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	repo := NewFindingRepository(&DB{DB: db})
	exact, err := repo.CountFacetsWhere(ctx, where, preds)
	if err != nil {
		t.Fatal(err)
	}
	before := rowsRead()
	capped, err := repo.CountFacetsWhereCapped(ctx, where, preds)
	if err != nil {
		t.Fatal(err)
	}
	if read := rowsRead() - before; read > findings {
		t.Errorf("the capped counts fetched %d rows of a table of %d; want each at most once", read, findings)
	}
	if capped[0] != findings/100 || !reflect.DeepEqual(capped, exact) {
		t.Errorf("capped counts %v, exact counts %v; want them equal, %d in all", capped, exact, findings/100)
	}
}
