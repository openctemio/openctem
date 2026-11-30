package integration

// Migration ci_run_verdict_revisions: additive. An existing run keeps its
// verdict and reads as revision 0 (judged before revisions existed), the
// switch is on for existing organizations, revisions are append-only, the
// ci_rejudge durable job kind is allowed. Down removes it all (and any
// queued ci_rejudge job); up again gives the same.
//
// Runs on a private database: everything up to the migration before, seed,
// up, down, up.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationCIRunVerdictRevisions(t *testing.T) {
	const dir = "../../migrations"
	v := testdb.MigrationVersion(t, dir, "ci_run_verdict_revisions")
	db := testdb.PrivateDatabase(t, "migrevs", dir)
	testdb.Migrate(t, db, dir, v, v, true)
	ctx := context.Background()

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const (
		tenant = "a2222222-2222-4222-8222-222222222222"
		asset  = "b2222222-2222-4222-8222-222222222222"
		run    = "c2222222-2222-4222-8222-222222222222"
		user   = "d2222222-2222-4222-8222-222222222222"
	)
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'r', 'mig-revs-a')`, tenant)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'github.com/acme/api', 'repository')`, asset, tenant)
	exec(`INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, status, verdict, verdict_detail, evaluated_at)
		VALUES ($1, $2, $3, 'github', 'https://issuer.example', 'github.com/acme/api', 'evaluated', 'fail', '{"verdict":"fail"}', NOW())`,
		run, tenant, asset)

	check := func(round string) {
		t.Helper()
		var verdict string
		var rev int
		var snapshot *string
		if err := db.QueryRowContext(ctx, `SELECT verdict, verdict_revision, policy_snapshot::text FROM ci_runs WHERE id = $1`, run).
			Scan(&verdict, &rev, &snapshot); err != nil || verdict != "fail" || rev != 0 || snapshot != nil {
			t.Fatalf("%s: existing run %s rev %d snapshot %v %v", round, verdict, rev, snapshot, err)
		}
		var on bool
		if err := db.QueryRowContext(ctx, `SELECT ci_reopen_on_decision FROM tenants WHERE id = $1`, tenant).Scan(&on); err != nil || !on {
			t.Fatalf("%s: switch %t %v", round, on, err)
		}
		exec(`INSERT INTO ci_run_verdicts (tenant_id, run_id, revision, verdict, detail, cause) VALUES ($1, $2, 1, 'fail', '{}', 'evaluate')`, tenant, run)
		if _, err := db.ExecContext(ctx, `UPDATE ci_run_verdicts SET verdict = 'pass' WHERE run_id = $1`, run); err == nil {
			t.Fatalf("%s: a revision was rewritten", round)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO ci_run_verdicts (tenant_id, run_id, revision, verdict, detail, cause)
			VALUES ($1, $2, 0, 'pass', '{}', 'evaluate')`, tenant, run); err == nil {
			t.Fatalf("%s: revision 0 was stored", round)
		}
		exec(`INSERT INTO ci_reopen_pauses (tenant_id, user_id, reopens) VALUES ($1, $2, 20)`, tenant, user)
		exec(`INSERT INTO ci_reopen_holds (tenant_id, user_id, repository_asset_id, pull_request, commit_sha, run_id)
			VALUES ($1, $2, $3, '7', 'abc', $4)`, tenant, user, asset, run)
		exec(`INSERT INTO durable_jobs (tenant_id, kind, subject_id, payload) VALUES ($1, 'ci_rejudge', $2, '{}')`, tenant, run)
	}

	testdb.Migrate(t, db, dir, v, v, false)
	check("up")
	testdb.Migrate(t, db, dir, v, v, true)
	for _, q := range []string{
		`SELECT count(*) FROM information_schema.tables WHERE table_name IN ('ci_run_verdicts', 'ci_reopen_pauses', 'ci_reopen_holds')`,
		`SELECT count(*) FROM information_schema.columns WHERE table_name = 'ci_runs' AND column_name IN ('policy_snapshot', 'verdict_revision', 'gate_job_id')`,
		`SELECT count(*) FROM durable_jobs WHERE kind = 'ci_rejudge'`,
	} {
		var n int
		if err := db.QueryRowContext(ctx, q).Scan(&n); err != nil || n != 0 {
			t.Fatalf("down left %d: %s %v", n, q, err)
		}
	}
	var verdict string
	if err := db.QueryRowContext(ctx, `SELECT verdict FROM ci_runs WHERE id = $1`, run).Scan(&verdict); err != nil || verdict != "fail" {
		t.Fatalf("down lost the run's verdict: %q %v", verdict, err)
	}
	testdb.Migrate(t, db, dir, v, v, false)
	check("up again")
}
