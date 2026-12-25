package postgres

import (
	"encoding/json"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// After a first import nobody has counted the tables yet. Closing the findings
// of a repository then still looks at each finding's own branches, never at
// every row of the organization once per finding.
func TestClosingReadsOnlyTheFindingsOwnBranches_DB(t *testing.T) {
	f := newCoverageFixture(t)
	ctx := t.Context()
	// Only a superuser may set the statistics aside.
	adb := testdb.OpenAdmin(t)
	b := f.countingBranches(t)
	const findings = 1000
	f.exec(t, `INSERT INTO findings (id, tenant_id, asset_id, branch_id, source, tool_name, message, severity, fingerprint, status)
		SELECT gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, 'dast', 'nuclei', 'm', 'high', $1::uuid::text || i, 'new' FROM generate_series(1, $4::int) i`,
		f.tenant, f.repoAsset, b.main, findings)
	f.exec(t, `INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, repository_id, status)
		SELECT f.tenant_id, f.id, b, f.asset_id, 'auto_fixed' FROM findings f, unnest(ARRAY[$2::uuid, $3::uuid]) b WHERE f.tenant_id = $1`,
		f.tenant, b.main, b.release)
	var ids []string
	if err := f.db.QueryRowContext(ctx, `SELECT array_agg(id::text) FROM findings WHERE tenant_id = $1`, f.tenant).Scan(pq.Array(&ids)); err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]struct {
		query string
		args  []any
	}{
		"default branch":   {resolveRepoCoverageStaleSQL, []any{f.tenant.String(), pq.Array(ids)}},
		"protected branch": {resolveFixedOnEveryCountingBranchSQL, []any{f.tenant.String(), pq.Array(ids), b.release.String()}},
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := adb.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			for _, q := range []string{
				`DELETE FROM pg_statistic WHERE starelid IN ('findings'::regclass, 'finding_branch_occurrences'::regclass, 'repository_branches'::regclass)`,
				`UPDATE pg_class SET reltuples = -1, relpages = 0 WHERE oid IN ('findings'::regclass, 'finding_branch_occurrences'::regclass, 'repository_branches'::regclass)`,
				`SET LOCAL statement_timeout = '60s'`,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			var raw []byte
			if err := tx.QueryRowContext(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+st.query, st.args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct{ Plan planLoops }
			if err := json.Unmarshal(raw, &plans); err != nil {
				t.Fatal(err)
			}
			if got := plans[0].Plan.Rows; got != findings {
				t.Fatalf("closed %v findings, want %d", got, findings)
			}
			for _, alias := range []string{"so", "dfo", "oo", "cbo"} {
				// Two branches per finding, read at most twice.
				if got := plans[0].Plan.read(alias); got > 4*findings {
					t.Errorf("the lookups in %s read %v rows for %d findings", alias, got, findings)
				}
			}
		})
	}
}
