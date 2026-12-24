package postgres

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type lastScanRig struct {
	t            *testing.T
	repo         *BranchRepository
	tenant, repY shared.ID
	exec         func(q string, args ...any)
}

func newLastScanRig(t *testing.T) *lastScanRig {
	t.Helper()
	db := openSensorDB(t)
	ctx := context.Background()
	r := &lastScanRig{t: t, repo: NewBranchRepository(&DB{DB: db}), tenant: seedTestTenant(ctx, t, db), repY: shared.NewID()}
	r.exec = func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`, r.repY.String(), r.tenant.String(), "repo-"+r.repY.String())
	r.exec(`INSERT INTO asset_repositories (asset_id) VALUES ($1)`, r.repY.String())
	return r
}

func (r *lastScanRig) branch(name string) *branch.Branch {
	r.t.Helper()
	b, err := branch.NewBranch(r.repY, name, branch.TypeOther)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.repo.Create(context.Background(), b); err != nil {
		r.t.Fatal(err)
	}
	return b
}

// The SQL puts a run on the branch cirun.Run.ReportBranch names, for every
// kind of run, and on no other. A fork's run is on none.
func TestBranchLastScan_Scope(t *testing.T) {
	r := newLastScanRig(t)
	ctx := context.Background()
	names := []string{"feature", "pull/7", "merge-requests/7", "merge-requests/source/feature", "tag:v1", "fork/pr-7", "fork/push", "v1"}
	branches := make([]*branch.Branch, len(names))
	for i, n := range names {
		branches[i] = r.branch(n)
	}
	check := func(stored, event, pr, ref string, fork bool) {
		t.Helper()
		run := cirun.Run{Branch: stored, Event: event, PullRequest: pr, Ref: ref, Fork: fork}
		want := run.ReportBranch()
		if fork {
			want = ""
		}
		r.exec(`DELETE FROM ci_runs WHERE tenant_id = $1`, r.tenant.String())
		r.exec(`INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch, event, pull_request, ref, fork, reports_count)
			VALUES ($1, $2, $3, 'gitlab', 'i', 'r', $4, $5, $6, $7, $8, 1)`,
			shared.NewID().String(), r.tenant.String(), r.repY.String(), stored, event, pr, ref, fork)
		for _, b := range branches {
			b.SetLastScan(nil)
		}
		if err := r.repo.AttachLastScan(ctx, branches...); err != nil {
			t.Fatal(err)
		}
		what := fmt.Sprintf("branch %q event %s pull request %q ref %s fork %v", stored, event, pr, ref, fork)
		for _, b := range branches {
			scanned := b.CurrentScannedAt() != nil
			if scanned && b.Name() != want {
				t.Errorf("%s marks %s, its results are on %q", what, b.Name(), want)
			}
			// A pull request stored under its source branch (before it had
			// its own scope) is the one case left out.
			if !scanned && b.Name() == want && (pr == "" || stored == want) {
				t.Errorf("%s does not mark %s", what, want)
			}
		}
	}
	for _, stored := range []string{"feature", "pull/7", "merge-requests/7", ""} {
		for _, event := range []string{"push", cirun.GitLabMergeRequestSource} {
			for _, pr := range []string{"", "7"} {
				for _, ref := range []string{"refs/heads/feature", "refs/tags/v1"} {
					check(stored, event, pr, ref, false)
					check(stored, event, pr, ref, true)
				}
			}
		}
	}
}

func TestOlderCommit(t *testing.T) {
	r := newLastScanRig(t)
	ctx := context.Background()
	b := r.branch("uat")
	sha := func(c string) string { return fmt.Sprintf("%040s", c) }
	b.UpdateLastCommit(sha("b"), "", "", "", b.CreatedAt())
	if err := r.repo.Update(ctx, b); err != nil {
		t.Fatal(err)
	}
	run := func(commit, pipeline, age string) {
		r.exec(`INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch, commit_sha, external_run_id, created_at)
			VALUES ($1, $2, $3, 'gitlab', 'i', 'r', 'uat', $4, $5, NOW() - $6::interval)`,
			shared.NewID().String(), r.tenant.String(), r.repY.String(), commit, pipeline, age)
	}
	older := func(commit string, want bool, why string) {
		t.Helper()
		got, err := r.repo.OlderCommit(ctx, b.ID(), commit)
		if err != nil || got != want {
			t.Errorf("%s: older = %v (%v), want %v", why, got, err, want)
		}
	}
	run(sha("a"), "1", "3 hours")
	older(sha("a"), false, "no run of the stored commit: the order is not known")
	run(sha("b"), "2", "2 hours")
	older(sha("a"), true, "a slow job of the earlier pipeline")
	run(sha("a"), "1", "1 hour")
	older(sha("a"), true, "the earlier pipeline run again")
	older(sha("c"), false, "a commit without a run")
	run(sha("c"), "3", "10 minutes")
	older(sha("c"), false, "a newer commit")
	run(sha("a"), "4", "5 minutes")
	older(sha("a"), false, "the branch was set back: a new pipeline of the old commit")
}

// Asking for a full scan never gives a repository a second default branch.
func TestEnsureDefaultBranch_NeverASecondDefault(t *testing.T) {
	r := newLastScanRig(t)
	ctx := context.Background()
	trunk := r.branch("trunk")
	if err := r.repo.SetDefaultBranch(ctx, r.repY, trunk.ID(), branch.DefaultSourceAdmin); err != nil {
		t.Fatal(err)
	}
	if err := NewCodeScanRepository(r.repo.db).EnsureDefaultBranch(ctx, r.tenant, r.repY, "main"); err != nil {
		t.Fatal(err)
	}
	all, err := r.repo.ListByRepository(ctx, r.repY)
	if err != nil || len(all) != 1 || all[0].Name() != "trunk" {
		t.Fatalf("branches after the request: %d (%v)", len(all), err)
	}
}
