package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The scopes CI records pull requests, fork events and tags on never count,
// also while the repository's default branch is not known: they are never the
// default branch (docs/architecture/branch-only-findings.md). Requires
// DATABASE_URL.
func TestBranchOnly_RequestScopesNeverCount(t *testing.T) {
	ctx := context.Background()
	f := newBranchOnlyFixture(ctx, t)
	repo := NewFindingRepository(&DB{DB: f.db})
	place := func(repository shared.ID, name string) *shared.ID {
		t.Helper()
		id := shared.NewID()
		f.branch(ctx, t, id, repository, name, "other", false)
		return &id
	}
	scopes := []string{"pull/5", "merge-requests/7", "merge-requests/source/main", "fork/pr-5", "fork/pull_request_target", "tag:v1.2.0"}
	for _, repository := range []shared.ID{f.noDefaultRepo, f.repo} {
		for _, name := range scopes {
			if id, _ := f.finding(ctx, t, f.tenant, repository, place(repository, name)); !f.branchOnly(ctx, t, id) {
				t.Errorf("a finding on %s counts (default known: %v)", name, repository == f.repo)
			}
		}
	}

	// A branch of the repository still counts while its default is not known,
	// also one whose name only begins like a scope.
	for _, name := range []string{"develop", "pull/request-template", "merge-requests/docs", "tag/v1.2.0"} {
		if id, _ := f.finding(ctx, t, f.tenant, f.noDefaultRepo, place(f.noDefaultRepo, name)); f.branchOnly(ctx, t, id) {
			t.Errorf("a finding on the branch %s does not count although no default is known", name)
		}
	}
	// No branch at all counts, as before.
	if id, _ := f.finding(ctx, t, f.tenant, f.noDefaultRepo, nil); f.branchOnly(ctx, t, id) {
		t.Error("a finding without a branch does not count")
	}

	// Another sighting on a request does not make a finding count; a branch
	// of the repository does.
	id, fp := f.finding(ctx, t, f.tenant, f.noDefaultRepo, place(f.noDefaultRepo, "pull/6"))
	see := func(branch *shared.ID) {
		t.Helper()
		f.exec(ctx, t, `INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, repository_id) VALUES ($1, $2, $3, $4)`,
			f.tenant.String(), id.String(), branch.String(), f.noDefaultRepo.String())
		if _, err := repo.PromoteBranchOnlyByFingerprints(ctx, f.tenant, []string{fp}); err != nil {
			t.Fatal(err)
		}
	}
	see(place(f.noDefaultRepo, "pull/7"))
	if !f.branchOnly(ctx, t, id) {
		t.Error("a second pull request made the finding count")
	}
	see(&f.orphanTop)
	if f.branchOnly(ctx, t, id) {
		t.Error("a branch of the repository did not make the finding count")
	}
}
