package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/infra/scm"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// branchList is a code host that lists branches, or cannot.
type branchList struct {
	scm.Client
	names []string
	err   error
}

func (b branchList) ListBranches(context.Context, string, scm.ListOptions) ([]scm.Branch, error) {
	var out []scm.Branch
	for _, n := range b.names {
		out = append(out, scm.Branch{Name: n, CommitSHA: "abc"})
	}
	return out, b.err
}

// The repository sync takes the code host's default branch over: also a
// renamed one, also when the branches cannot be listed, with an audit entry
// for a change only, and never over a default a person chose.
func TestRepositorySyncFollowsTheCodeHostsDefaultBranch(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, pdb := context.Background(), &postgres.DB{DB: db}
	tenant, repo := shared.NewID(), shared.NewID()
	for q, args := range map[string][]any{
		`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`: {tenant.String(), "t-" + tenant.String()[:8] + tenant.String()[28:]},
	} {
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'github.com/acme/sync', 'repository')`, repo.String(), tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO asset_repositories (asset_id, full_name) VALUES ($1, 'acme/sync') ON CONFLICT (asset_id) DO NOTHING`, repo.String()); err != nil {
		t.Fatal(err)
	}
	branches := postgres.NewBranchRepository(pdb)
	svc := integration.NewIntegrationService(nil, nil, nil, logger.NewNop())
	svc.SetRepoImportRepos(postgres.NewAssetRepository(pdb), postgres.NewRepositoryExtensionRepository(pdb), branches)
	aud := &renameAudits{}
	svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(pdb), aud)
	sync := func(c branchList, def string) string {
		t.Helper()
		svc.SyncBranchesForTest(ctx, c, tenant, repo, scm.Repository{FullName: "acme/sync", DefaultBranch: def})
		names, err := branches.DefaultBranchNames(ctx, repo)
		if err != nil || len(names) != 1 {
			t.Fatalf("default branches %v (%v)", names, err)
		}
		return names[0]
	}

	if d := sync(branchList{names: []string{"main", "x"}}, "main"); d != "main" || len(aud.events) != 1 {
		t.Fatalf("first sync: %q, %d audit entries", d, len(aud.events))
	}
	if d := sync(branchList{names: []string{"main", "x"}}, "main"); d != "main" || len(aud.events) != 1 {
		t.Fatalf("no change: %q, %d audit entries", d, len(aud.events))
	}
	if d := sync(branchList{names: []string{"trunk", "x"}}, "trunk"); d != "trunk" || len(aud.events) != 2 ||
		aud.events[1].Metadata["previous"] != "main" || aud.tenants[1] != tenant.String() {
		t.Fatalf("renamed: %q, audit %+v", d, aud.events)
	}
	if d := sync(branchList{err: errors.New("no access")}, "next"); d != "next" {
		t.Fatalf("branches not listed: %q", d)
	}
	x, err := branches.GetByName(ctx, repo, "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := branches.SetDefaultBranch(ctx, repo, x.ID(), branch.DefaultSourceAdmin); err != nil {
		t.Fatal(err)
	}
	if d := sync(branchList{names: []string{"next", "x"}}, "next"); d != "x" || len(aud.events) != 3 {
		t.Fatalf("a sync replaced the default a person chose: %q, %d audit entries", d, len(aud.events))
	}
	// What the code host says is kept beside it: the page asks the person.
	facts, err := postgres.NewRepositoryExtensionRepository(pdb).KnownFacts(ctx, tenant, []shared.ID{repo})
	if f := facts[repo]; err != nil || f.DefaultBranch != "x" || f.HostDefaultBranch != "next" {
		t.Fatalf("known: %+v (%v), want default x and the code host's next", f, err)
	}
}

// The code host names the branch that already is the only default, marked by
// nobody or by a report: the mark becomes the host's, so no later run takes
// it off. The default did not change, so neither the audit log nor the
// repository's history gets an entry.
func TestCodeHostNamesTheMarkedDefault(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, pdb := context.Background(), &postgres.DB{DB: db}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	tenant := shared.NewID()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenant.String(), "t-"+tenant.String()[24:])
	branches := postgres.NewBranchRepository(pdb)
	for was, want := range map[string]string{"": "provider", "inferred": "provider", "connection": "connection", "admin": "admin"} {
		t.Run("source "+was, func(t *testing.T) {
			repo := shared.NewID()
			exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`, repo.String(), tenant.String(), "github.com/acme/"+repo.String())
			exec(`INSERT INTO asset_repositories (asset_id, full_name) VALUES ($1, $2) ON CONFLICT (asset_id) DO NOTHING`, repo.String(), "acme/"+repo.String())
			exec(`INSERT INTO repository_branches (repository_id, name, is_default, default_source) VALUES ($1, 'main', true, NULLIF($2, ''))`, repo.String(), was)
			svc := integration.NewIntegrationService(nil, nil, nil, logger.NewNop())
			svc.SetRepoImportRepos(postgres.NewAssetRepository(pdb), postgres.NewRepositoryExtensionRepository(pdb), branches)
			aud := &renameAudits{}
			svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(pdb), aud)
			// The branches are not listed: only the default is known.
			svc.SyncBranchesForTest(ctx, branchList{err: errors.New("no access")}, tenant, repo, scm.Repository{FullName: "acme/x", DefaultBranch: "main"})

			b, err := branches.GetDefaultBranch(ctx, repo)
			if err != nil || b.Name() != "main" || string(b.DefaultSource()) != want {
				t.Fatalf("default branch %+v (%v), want main named by %q", b, err, want)
			}
			if cleared, err := branches.ClearAssumedDefault(ctx, repo); err != nil || cleared {
				t.Errorf("the next run took the mark off (%v)", err)
			}
			var history int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM asset_change_events WHERE asset_id = $1 AND attribute = 'default_branch'`, repo.String()).Scan(&history); err != nil {
				t.Fatal(err)
			}
			if history != 0 || len(aud.events) != 0 {
				t.Errorf("no default changed, and %d history and %d audit entries", history, len(aud.events))
			}
		})
	}
}
