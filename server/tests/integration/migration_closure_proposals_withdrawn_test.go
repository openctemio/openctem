package integration

// Migration closure_proposals_withdrawn: proposals of repository findings were
// recorded but never listed. The upgrade lists those that are still true and
// withdraws the others with the reason: closed since, seen again since, or not
// of the default branch any more. No finding changes and no row is removed.
//
// Runs on a private database: everything up to the migration before, 10,000
// old proposals, up, down, up.

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationClosureProposalsWithdrawn(t *testing.T) {
	const dir = "../../migrations"
	v := testdb.MigrationVersion(t, dir, "closure_proposals_withdrawn")
	db := testdb.PrivateDatabase(t, "migclosure", dir)
	testdb.Migrate(t, db, dir, v, v, true)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const (
		tenant  = "a3333333-3333-4333-8333-333333333333"
		repo    = "b3333333-3333-4333-8333-333333333333"
		main    = "c3333333-3333-4333-8333-333333333333"
		release = "d3333333-3333-4333-8333-333333333333"
		old     = "e3333333-3333-4333-8333-333333333333"
	)
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'c', 'mig-closure')`, tenant)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'gitlab.example.com/acme/api', 'repository')`, repo, tenant)
	exec(`INSERT INTO asset_repositories (asset_id) VALUES ($1)`, repo)
	exec(`INSERT INTO repository_branches (id, repository_id, name, is_default, is_protected) VALUES
		($1::uuid, $4::uuid, 'main', true, false), ($2::uuid, $4::uuid, 'release/1.x', false, true), ($3::uuid, $4::uuid, 'old-default', false, false)`, main, release, old, repo)
	// Six kinds, by the last digit of the number; the kind is the rule.
	exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, severity, fingerprint, status, branch_id, last_seen_at)
		SELECT gen_random_uuid(), $1::uuid, $2::uuid, 'sast', 'semgrep', k.kind, 'm', 'medium', 'fp-' || i,
			CASE k.kind WHEN 'closed' THEN 'false_positive' ELSE 'new' END,
			CASE k.kind WHEN 'no_branch' THEN NULL WHEN 'left_default' THEN $4::uuid ELSE $3::uuid END,
			CASE k.kind WHEN 'seen_again' THEN now() ELSE now() - interval '3 days' END
		FROM generate_series(0, 9999) i,
			LATERAL (SELECT (ARRAY['true','true','true','true','true','no_branch','closed','seen_again','left_default','on_protected'])[1 + i % 10] AS kind) k`,
		tenant, repo, main, old)
	exec(`INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, repository_id, status)
		SELECT tenant_id, id, $2::uuid, asset_id, 'open' FROM findings WHERE tenant_id = $1 AND rule_id = 'on_protected'`, tenant, release)
	exec(`INSERT INTO finding_closure_proposals (tenant_id, finding_id, method, evidence_at, proposed_at)
		SELECT tenant_id, id, 'ci_default_branch', now() - interval '1 day', now() - interval '1 day' FROM findings WHERE tenant_id = $1`, tenant)
	var findings string
	sum := `SELECT md5(string_agg(id::text || status || updated_at::text, ',' ORDER BY id)) FROM findings WHERE tenant_id = $1`
	if err := db.QueryRowContext(ctx, sum, tenant).Scan(&findings); err != nil {
		t.Fatal(err)
	}

	check := func(round, leftDefault string) {
		t.Helper()
		rows, err := db.QueryContext(ctx, `SELECT f.rule_id, p.state, p.reason, count(*) FROM finding_closure_proposals p
			JOIN findings f ON f.id = p.finding_id WHERE p.tenant_id = $1 GROUP BY 1, 2, 3`, tenant)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[string]int{}
		for rows.Next() {
			var kind, state, reason string
			var n int
			if err := rows.Scan(&kind, &state, &reason, &n); err != nil {
				t.Fatal(err)
			}
			got[kind+" "+state+" "+reason] = n
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		want := map[string]int{
			"true pending ": 5000, "no_branch pending ": 1000,
			// True again once the protected branch is fixed; not listed until then.
			"on_protected pending ":                1000,
			"closed canceled status_changed":       1000,
			"seen_again canceled seen_again":       1000,
			"left_default canceled " + leftDefault: 1000,
		}
		for k, n := range want {
			if got[k] != n {
				t.Errorf("%s: %q = %d, want %d (all: %v)", round, k, got[k], n, got)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: %v", round, got)
		}
		var after string
		if err := db.QueryRowContext(ctx, sum, tenant).Scan(&after); err != nil || after != findings {
			t.Errorf("%s: the upgrade changed findings (%v)", round, err)
		}
	}
	start := time.Now()
	testdb.Migrate(t, db, dir, v, v, false)
	t.Logf("10,000 old proposals: up in %v, 3,000 withdrawn, 7,000 kept", time.Since(start))
	check("up", "not_default_branch")
	testdb.Migrate(t, db, dir, v, v, true)
	check("down", "status_changed")
	testdb.Migrate(t, db, dir, v, v, false)
	check("up again", "status_changed")
}
