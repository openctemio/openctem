package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A default branch records who set it. The code host connection replaces an
// inferred, imported or older default, never an administrator's, and only
// within the one repository; a branch of another repository is not found.
func TestBranchDefaultSourceAndReplace(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewBranchRepository(&DB{DB: db})
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	newRepo := func() shared.ID {
		t.Helper()
		tenant := seedTestTenant(ctx, t, db)
		id := shared.NewID()
		mustExec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1,$2,$3,'repository')`, id.String(), tenant.String(), "repo-"+id.String())
		mustExec(`INSERT INTO asset_repositories (asset_id) VALUES ($1)`, id.String())
		return id
	}
	mk := func(repoID shared.ID, name string) *branch.Branch {
		t.Helper()
		b, err := branch.NewBranch(repoID, name, branch.TypeOther)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.Create(ctx, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	source := func(repoID shared.ID) (string, branch.DefaultSource) {
		t.Helper()
		d, err := repo.GetDefaultBranch(ctx, repoID)
		if err != nil {
			t.Fatal(err)
		}
		return d.Name(), d.DefaultSource()
	}

	a := newRepo()
	mainA, trunkA := mk(a, "main"), mk(a, "trunk")
	// Inferred, then replaced by the connection (audited by the caller).
	if err := repo.SetDefaultBranch(ctx, a, mainA.ID(), branch.DefaultSourceInferred); err != nil {
		t.Fatal(err)
	}
	if n, s := source(a); n != "main" || s != branch.DefaultSourceInferred {
		t.Fatalf("inferred: %s %s", n, s)
	}
	if ok, err := repo.ReplaceDefaultBranch(ctx, a, trunkA.ID(), branch.DefaultSourceConnection); err != nil || !ok {
		t.Fatalf("replace inferred: %v %v", ok, err)
	}
	if n, s := source(a); n != "trunk" || s != branch.DefaultSourceConnection {
		t.Fatalf("after replace: %s %s", n, s)
	}
	var defaults int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM repository_branches WHERE repository_id = $1 AND is_default`, a.String()).Scan(&defaults); err != nil || defaults != 1 {
		t.Fatalf("defaults = %d %v", defaults, err)
	}
	var oldSource *string
	if err := db.QueryRowContext(ctx, `SELECT default_source FROM repository_branches WHERE id = $1`, mainA.ID().String()).Scan(&oldSource); err != nil || oldSource != nil {
		t.Fatalf("previous default keeps a source: %v %v", oldSource, err)
	}
	// Already the default: nothing to do.
	if ok, err := repo.ReplaceDefaultBranch(ctx, a, trunkA.ID(), branch.DefaultSourceConnection); err != nil || ok {
		t.Fatalf("same branch: %v %v", ok, err)
	}

	// An administrator's default is never replaced.
	if err := repo.SetDefaultBranch(ctx, a, mainA.ID(), branch.DefaultSourceAdmin); err != nil {
		t.Fatal(err)
	}
	if ok, err := repo.ReplaceDefaultBranch(ctx, a, trunkA.ID(), branch.DefaultSourceConnection); err != nil || ok {
		t.Fatalf("admin replaced: %v %v", ok, err)
	}
	if n, s := source(a); n != "main" || s != branch.DefaultSourceAdmin {
		t.Fatalf("admin default: %s %s", n, s)
	}

	// A default set before sources were kept (NULL) is replaceable.
	b := newRepo()
	mainB, trunkB := mk(b, "main"), mk(b, "trunk")
	mustExec(`UPDATE repository_branches SET is_default = true, last_commit_sha = 'abc1234' WHERE id = $1`, mainB.ID().String())
	if n, s := source(b); n != "main" || s != "" {
		t.Fatalf("legacy: %s %q", n, s)
	}
	if ok, err := repo.ReplaceDefaultBranch(ctx, b, trunkB.ID(), branch.DefaultSourceConnection); err != nil || !ok {
		t.Fatalf("replace legacy: %v %v", ok, err)
	}

	// Another repository's branch (another tenant): not found, nothing moves.
	if ok, err := repo.ReplaceDefaultBranch(ctx, b, mainA.ID(), branch.DefaultSourceConnection); !errors.Is(err, branch.ErrNotFound) || ok {
		t.Fatalf("cross-repository: %v %v", ok, err)
	}
	if n, _ := source(b); n != "trunk" {
		t.Fatalf("cross-repository moved the default: %s", n)
	}
	if n, _ := source(a); n != "main" {
		t.Fatalf("cross-repository moved a's default: %s", n)
	}
	// The connection may not claim to be an administrator; unknown sources are refused.
	if _, err := repo.ReplaceDefaultBranch(ctx, b, mainB.ID(), branch.DefaultSourceAdmin); err == nil {
		t.Fatal("admin source accepted by ReplaceDefaultBranch")
	}
	if err := repo.SetDefaultBranch(ctx, b, mainB.ID(), "robot"); err == nil {
		t.Fatal("unknown source accepted")
	}
	// The check constraint refuses an unknown source written directly.
	if _, err := db.ExecContext(ctx, `UPDATE repository_branches SET default_source = 'robot' WHERE id = $1`, mainB.ID().String()); err == nil {
		t.Fatal("constraint accepted an unknown source")
	}

	// An administrator creating a default branch records the source.
	c := newRepo()
	admin, _ := branch.NewBranch(c, "stable", branch.TypeOther)
	admin.SetDefault(true)
	admin.SetDefaultSource(branch.DefaultSourceAdmin)
	if err := repo.Create(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if n, s := source(c); n != "stable" || s != branch.DefaultSourceAdmin {
		t.Fatalf("created admin default: %s %s", n, s)
	}
}
