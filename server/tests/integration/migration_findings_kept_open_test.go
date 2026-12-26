package integration

// Migration findings_kept_open: "Keep open" answered only the offered closing
// before. The upgrade applies it to open findings whose latest decision was
// "Keep open" and that no scan saw since; closed ones and other findings stay
// as they are.
//
// Runs on a private database: everything up to the migration before, 10,000
// old decisions, up, down, up.

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationFindingsKeptOpen(t *testing.T) {
	const dir = "../../migrations"
	v := testdb.MigrationVersion(t, dir, "findings_kept_open")
	db := testdb.PrivateDatabase(t, "migkeptopen", dir)
	testdb.Migrate(t, db, dir, v, v, true)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const (
		tenant = "a4444444-4444-4444-8444-444444444444"
		repo   = "b4444444-4444-4444-8444-444444444444"
		main   = "c4444444-4444-4444-8444-444444444444"
		side   = "d4444444-4444-4444-8444-444444444444"
	)
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'k', 'mig-kept-open')`, tenant)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'gitlab.example.com/acme/api', 'repository')`, repo, tenant)
	exec(`INSERT INTO asset_repositories (asset_id) VALUES ($1)`, repo)
	exec(`INSERT INTO repository_branches (id, repository_id, name, is_default) VALUES ($1::uuid, $3::uuid, 'main', true), ($2::uuid, $3::uuid, 'side', false)`, main, side, repo)
	// Five kinds, by the last digit of the number; the kind is the rule.
	exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, severity, fingerprint, status, closure_reason, verification, branch_id, last_seen_at)
		SELECT gen_random_uuid(), $1::uuid, $2::uuid, 'sast', 'semgrep', k.kind, 'm', 'medium', 'fp-' || i,
			CASE k.kind WHEN 'closed' THEN 'resolved' ELSE 'new' END, CASE k.kind WHEN 'closed' THEN 'fixed' END, CASE k.kind WHEN 'closed' THEN 'covered_scan' END, $3::uuid,
			CASE k.kind WHEN 'seen_again' THEN now() ELSE now() - interval '3 days' END
		FROM generate_series(0, 9999) i,
			LATERAL (SELECT (ARRAY['kept','offered_again','closed','seen_again','confirmed_later'])[1 + i % 5] AS kind) k`, tenant, repo, main)
	exec(`INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, repository_id, status, resolved_at, resolved_reason)
		SELECT f.tenant_id, f.id, b.id, f.asset_id, 'auto_fixed', now(), 'not_seen_in_scan' FROM findings f, (VALUES ($2::uuid), ($3::uuid)) b(id) WHERE f.tenant_id = $1`, tenant, main, side)
	decided := `INSERT INTO finding_closure_proposals (tenant_id, finding_id, method, state, evidence_at, proposed_at, decided_at, reason)
		SELECT tenant_id, id, 'ci_default_branch', $2::text, now() - $3::interval, now() - $3::interval, CASE WHEN $2::text <> 'pending' THEN now() - $3::interval END,
			CASE $2::text WHEN 'dismissed' THEN 'other' ELSE '' END
		FROM findings WHERE tenant_id = $1 AND ($4::text = '' OR rule_id = $4::text)`
	exec(decided, tenant, "dismissed", "1 day", "")
	exec(decided, tenant, "confirmed", "2 hours", "confirmed_later")
	exec(decided, tenant, "pending", "1 hour", "offered_again")
	const untouchedSQL = `SELECT md5(string_agg(id::text || status || COALESCE(updated_at::text, ''), ',' ORDER BY id)) FROM findings
		WHERE tenant_id = $1 AND rule_id NOT IN ('kept', 'offered_again')`
	var untouched string
	if err := db.QueryRowContext(ctx, untouchedSQL, tenant).Scan(&untouched); err != nil {
		t.Fatal(err)
	}

	check := func(round string) {
		t.Helper()
		count := func(what, q string, want int) {
			t.Helper()
			var n int
			if err := db.QueryRowContext(ctx, q, tenant).Scan(&n); err != nil {
				t.Fatalf("%s: %s: %v", round, what, err)
			}
			if n != want {
				t.Errorf("%s: %s: %d, want %d", round, what, n, want)
			}
		}
		count("kept open", `SELECT count(*) FROM findings WHERE tenant_id = $1 AND kept_open_evidence_at IS NOT NULL AND rule_id IN ('kept', 'offered_again')`, 4000)
		count("others", `SELECT count(*) FROM findings WHERE tenant_id = $1 AND kept_open_evidence_at IS NOT NULL AND rule_id NOT IN ('kept', 'offered_again')`, 0)
		count("still offered", `SELECT count(*) FROM finding_closure_proposals WHERE tenant_id = $1 AND state = 'pending'`, 0)
		count("open on the default branch", `SELECT count(*) FROM finding_branch_occurrences o JOIN repository_branches b ON b.id = o.branch_id
			WHERE o.tenant_id = $1 AND o.status = 'open' AND b.is_default`, 4000)
		count("changed on another branch", `SELECT count(*) FROM finding_branch_occurrences o JOIN repository_branches b ON b.id = o.branch_id
			WHERE o.tenant_id = $1 AND o.status = 'open' AND NOT b.is_default`, 0)
		var now string
		if err := db.QueryRowContext(ctx, untouchedSQL, tenant).Scan(&now); err != nil || now != untouched {
			t.Errorf("%s: other findings changed (%v)", round, err)
		}
	}
	start := time.Now()
	testdb.Migrate(t, db, dir, v, v, false)
	t.Logf("10,000 old decisions: up in %v", time.Since(start))
	check("up")
	testdb.Migrate(t, db, dir, v, v, true)
	testdb.Migrate(t, db, dir, v, v, false)
	check("up again")
}
