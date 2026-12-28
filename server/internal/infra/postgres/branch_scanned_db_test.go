package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Only what a scan leaves tells that a branch was scanned, and only the
// branch's own tenant learns it.
func TestBranchScanned(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewBranchRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	exec := func(t *testing.T, q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	const run = `INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch, reports_count, event, pull_request, fork)
		SELECT uuid_generate_v7(), a.tenant_id, a.id, 'gitlab', 'https://gitlab.example.com', a.name, `
	for _, c := range []struct {
		name, leave string // leave: $1 the repository, $2 the branch
		want        bool
	}{
		{"named only", ``, false},
		{"a run that reported", run + `'main', 1, 'push', '', false FROM assets a WHERE a.id = $1 AND $2::uuid IS NOT NULL`, true},
		{"a run that reported nothing", run + `'main', 0, 'push', '', false FROM assets a WHERE a.id = $1 AND $2::uuid IS NOT NULL`, false},
		{"a run of another branch", run + `'develop', 1, 'push', '', false FROM assets a WHERE a.id = $1 AND $2::uuid IS NOT NULL`, false},
		{"a tag's run", run + `'', 1, 'push', '', false FROM assets a WHERE a.id = $1 AND $2::uuid IS NOT NULL`, false},
		{"a merge request from a branch of that name", run + `'main', 1, 'merge_request_event', '', false FROM assets a WHERE a.id = $1 AND $2::uuid IS NOT NULL`, false},
		{"a pull request", run + `'main', 1, 'pull_request', '7', false FROM assets a WHERE a.id = $1 AND $2::uuid IS NOT NULL`, false},
		{"a fork's run", run + `'main', 1, 'workflow_run', '', true FROM assets a WHERE a.id = $1 AND $2::uuid IS NOT NULL`, false},
		{"a recorded scan", `UPDATE repository_branches SET last_scanned_at = NOW() WHERE repository_id = $1 AND id = $2`, true},
		{"a finding seen there, fixed since", `WITH f AS (INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint)
				SELECT tenant_id, id, 'sast', 'semgrep', 'm', 'high', id::text FROM assets WHERE id = $1 RETURNING id, tenant_id, asset_id)
			INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, repository_id, status) SELECT tenant_id, id, $2, asset_id, 'auto_fixed' FROM f`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, b := shared.NewID(), shared.NewID()
			exec(t, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`, r.String(), tenant.String(), "repo-"+r.String())
			exec(t, `INSERT INTO asset_repositories (asset_id) VALUES ($1) ON CONFLICT (asset_id) DO NOTHING`, r.String())
			exec(t, `INSERT INTO repository_branches (id, repository_id, name, is_default, default_source, last_commit_sha, last_commit_at)
				VALUES ($1, $2, 'main', true, 'provider', 'abc1234', NOW())`, b.String(), r.String())
			if c.leave != "" {
				exec(t, c.leave, r.String(), b.String())
			}
			if got, err := repo.BranchScanned(ctx, tenant, b); err != nil || got != c.want {
				t.Errorf("scanned = %v (%v), want %v", got, err, c.want)
			}
			if got, err := repo.BranchScanned(ctx, other, b); err != nil || got {
				t.Errorf("another tenant is told %v (%v)", got, err)
			}
		})
	}
}
