package postgres

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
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

// The whole name finds one branch, however many contain it, and no pattern
// character counts. What cannot be a default branch can be left out.
func TestBranchList_ExactNameAndCanBeDefault(t *testing.T) {
	r := newLastScanRig(t)
	ctx := context.Background()
	for i := range 25 {
		r.branch(fmt.Sprintf("a%02d/release_1", i))
	}
	for _, n := range []string{"release_1", "Release_1", "releasex1", "pull/7", "merge-requests/7", "fork/push", "tag:v1"} {
		r.branch(n)
	}
	list := func(f branch.Filter) []string {
		t.Helper()
		f.RepositoryID = &r.repY
		res, err := r.repo.List(ctx, f, branch.ListOptions{}, pagination.New(1, 100))
		if err != nil {
			t.Fatal(err)
		}
		if int(res.Total) != len(res.Data) {
			t.Fatalf("total %d, listed %d", res.Total, len(res.Data))
		}
		names := make([]string, 0, len(res.Data))
		for _, b := range res.Data {
			names = append(names, b.Name())
		}
		return names
	}
	if got := list(branch.Filter{ExactName: "release_1"}); len(got) != 1 || got[0] != "release_1" {
		t.Fatalf("exact name = %v", got)
	}
	if got := list(branch.Filter{ExactName: "release"}); len(got) != 0 {
		t.Fatalf("a part of a name = %v", got)
	}
	got := list(branch.Filter{CanBeDefault: true})
	if len(got) != 28 {
		t.Fatalf("can be default: %d of 28: %v", len(got), got)
	}
	for _, n := range got {
		if branch.NeverDefault(n) {
			t.Errorf("%s cannot be a default branch", n)
		}
	}
}
