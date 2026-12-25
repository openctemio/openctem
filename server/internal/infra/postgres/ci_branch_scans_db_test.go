package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The last run of every branch, by the branch its findings are recorded on;
// another organization's runs never answer. Requires DATABASE_URL.
func TestBranchScans(t *testing.T) {
	ctx := context.Background()
	f := newBranchOnlyFixture(ctx, t)
	repo := NewCIRunRepository(&DB{DB: f.db})
	minute := 0
	run := func(tenant, asset shared.ID, event, ref, branch, pr string, fork bool, tools string, snapshot string, reports int) shared.ID {
		t.Helper()
		minute++
		id := shared.NewID()
		f.exec(ctx, t, `INSERT INTO ci_runs (id, tenant_id, provider, issuer, repository, repository_asset_id, ref, branch, commit_sha,
				event, pull_request, fork, tools, policy_snapshot, reports_count, status, created_at)
			VALUES ($1, $2, 'gitlab', 'https://gitlab.example.com', 'gitlab.example.com/acme/api', $3, $4, $5, repeat('a', 40),
				$6, $7, $8, $9::jsonb, NULLIF($10, '')::jsonb, $11, 'evaluated', NOW() - INTERVAL '1 day' + make_interval(mins => $12))`,
			id.String(), tenant.String(), asset.String(), ref, branch, event, pr, fork, tools, snapshot, reports, minute)
		return id
	}
	const trivy, both = `[{"name":"trivy"}]`, `[{"name":"trivy"},{"name":"opengrep"}]`
	run(f.tenant, f.repo, "push", "refs/heads/main", "main", "", false, trivy, "", 1)
	run(f.tenant, f.repo, "push", "refs/heads/main", "main", "", false, both, "", 2) // the newer one answers
	run(f.tenant, f.repo, "push", "refs/heads/main", "main", "", false, "[]", "", 0) // nothing was reported
	run(f.tenant, f.repo, "push", "refs/heads/dev", "dev", "", false, both, `{"uploads_not_applied": 1}`, 2)
	run(f.tenant, f.repo, "push", "refs/heads/rel", "rel", "", false, both, `{"uploads_not_applied": 0}`, 2)
	pending := run(f.tenant, f.repo, "push", "refs/heads/dead", "dead", "", false, trivy, "", 2)
	f.exec(ctx, t, `INSERT INTO ingest_jobs (id, tenant_id, report_id, payload, payload_sha, status, kind, source_ref)
		VALUES ($1, $2, $1::uuid::text, ''::bytea, ''::bytea, 'dead', 'ci_results', $3)`, shared.NewID().String(), f.tenant.String(), pending.String())
	// Its results arrived, nobody knows yet whether its scans worked.
	running := run(f.tenant, f.repo, "push", "refs/heads/running", "running", "", false, both, "", 2)
	f.exec(ctx, t, `UPDATE ci_runs SET status = 'running' WHERE id = $1`, running.String())
	run(f.tenant, f.repo, "merge_request_event", "refs/heads/rel", "rel", "", false, both, "", 1)
	run(f.tenant, f.repo, "pull_request", "refs/pull/5/merge", "pull/5", "5", false, both, "", 1)
	run(f.tenant, f.repo, "push", "refs/tags/v1", "", "", false, both, "", 1)

	// A sensor or an import scanned it; the code host only listed the other.
	f.exec(ctx, t, `UPDATE repository_branches SET last_scanned_at = NOW() WHERE id = $1`, f.feature.String())
	f.exec(ctx, t, `UPDATE repository_branches SET last_commit_sha = repeat('b', 40) WHERE id = $1`, f.release.String())

	names := []string{"main", "rel", "feature/x", "release/1"}
	got, err := repo.BranchScans(ctx, f.tenant, f.repo, names)
	if err != nil {
		t.Fatal(err)
	}
	if len(got["main"].Tools) != 2 {
		t.Errorf("main: %+v, want the newest run that reported", got["main"])
	}
	for name, want := range map[string]string{
		"rel": "", "tag:v1": "", "nothing": cirun.NotComparableNeverScanned,
		"feature/x": cirun.NotComparableDifferentTools, "release/1": cirun.NotComparableNeverScanned,
		"dev": cirun.NotComparableUploadRefused, "dead": cirun.NotComparableUploadRefused,
		"running":                   cirun.NotComparableNotJudged,
		"merge-requests/source/rel": cirun.NotComparablePartial, "pull/5": cirun.NotComparablePartial,
	} {
		if r := cirun.NotComparableReason(got["main"], got[name]); r != want {
			t.Errorf("%s: %q, want %q (%+v)", name, r, want, got[name])
		}
	}
	// Another organization that names the repository reads none of it.
	if other, err := repo.BranchScans(ctx, shared.NewID(), f.repo, names); err != nil || len(other) != 0 {
		t.Errorf("another organization read %d branches, %v", len(other), err)
	}
}
