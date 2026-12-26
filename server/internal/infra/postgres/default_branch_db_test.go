package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The pick among branches marked default, the writer that made a second one,
// and what counts as named by nobody.
func TestDefaultBranchPick(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewBranchRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	newRepo := func(cloneURL string) shared.ID {
		t.Helper()
		id := shared.NewID()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`, id.String(), tenant.String(), "repo-"+id.String())
		exec(`INSERT INTO asset_repositories (asset_id, clone_url) VALUES ($1, NULLIF($2, ''))`, id.String(), cloneURL)
		return id
	}
	mark := func(r shared.ID, name, source, sha, age string) {
		t.Helper()
		exec(`INSERT INTO repository_branches (repository_id, name, is_default, default_source, last_commit_sha, created_at)
			VALUES ($1, $2, true, NULLIF($3, ''), NULLIF($4, ''), NOW() - $5::interval)`, r.String(), name, source, sha, age)
	}
	want := func(why string, r shared.ID, name string) {
		t.Helper()
		b, err := repo.GetDefaultBranch(ctx, r)
		switch {
		case name == "" && !errors.Is(err, branch.ErrNotFound):
			t.Errorf("%s: %v %v, want not known", why, b, err)
		case name != "" && (err != nil || b.Name() != name):
			t.Errorf("%s: %v %v, want %s", why, b, err, name)
		}
	}
	const clone = "https://gitlab.example.com/group/app.git"

	r := newRepo("")
	mark(r, "main", "", "", "9 days")
	want("assumed only", r, "")
	mark(r, "trunk", "", "abc1234", "1 day")
	want("assumed, and one that was reported on", r, "trunk")

	r = newRepo("")
	mark(r, "main", "", "abc1234", "9 days")
	want("main that was reported on", r, "main")
	mark(r, "trunk", "connection", "", "1 day")
	want("a known source wins over a report", r, "trunk")

	r = newRepo(clone)
	mark(r, "main", "", "", "1 day")
	want("an imported repository", r, "main")
	mark(r, "develop", "", "abc1234", "1 hour")
	want("the one that was reported on wins over an older one", r, "develop")

	r = newRepo("")
	mark(r, "main", "admin", "", "1 day")
	want("a person's choice", r, "main")
	if ok, err := repo.ClearAssumedDefault(ctx, r); err != nil || ok {
		t.Errorf("a person's choice was cleared: %v %v", ok, err)
	}

	// The full scan request names no default branch for a repository nobody
	// described, nor a second one.
	scans := NewCodeScanRepository(&DB{DB: db})
	r = newRepo("")
	if err := scans.EnsureDefaultBranch(ctx, tenant, r, "main"); err != nil {
		t.Fatal(err)
	}
	want("a full scan was requested, nothing known", r, "")
	r = newRepo(clone)
	mark(r, "trunk", "provider", "", "1 day")
	if err := scans.EnsureDefaultBranch(ctx, tenant, r, "main"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM repository_branches WHERE repository_id = $1`, r.String()).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d branches after a full scan request, want 1 (%v)", n, err)
	}

	// The first run that names a default replaces an assumed one.
	r = newRepo("")
	mark(r, "main", "", "", "1 day")
	exec(`INSERT INTO repository_branches (repository_id, name) VALUES ($1, 'develop')`, r.String())
	dev, err := repo.GetByName(ctx, r, "develop")
	if err != nil {
		t.Fatal(err)
	}
	if set, err := repo.SetDefaultBranchIfNone(ctx, r, dev.ID(), branch.DefaultSourceInferred); err != nil || !set {
		t.Errorf("set while main is only assumed: %v %v", set, err)
	}
	want("after a run named it", r, "develop")
}
