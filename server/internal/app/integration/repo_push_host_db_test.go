package integration_test

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A push event moves the default branch of the repository on the host it came
// from only: another code host may have a repository of the same path.
func TestPushEvent_OnlyTheRepositoryOfItsHost(t *testing.T) {
	ctx := context.Background()
	const gitlab, github = "gitlab.example.com/acme/shop", "github.com/acme/shop"
	for _, c := range []struct {
		name, host string
		stored     []string
		moved      string // the repository whose default branch moves
	}{
		{"only the GitLab one is stored", "github.com", []string{gitlab}, ""},
		{"both are stored", "github.com", []string{gitlab, github}, github},
		{"the event's host is not known", "", []string{gitlab}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newImportRig(t)
			pdb := &postgres.DB{DB: r.db}
			branches := postgres.NewBranchRepository(pdb)
			svc := integration.NewIntegrationService(nil, nil, nil, logger.NewNop())
			svc.SetRepoImportRepos(postgres.NewAssetRepository(pdb), postgres.NewRepositoryExtensionRepository(pdb), branches)
			svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(pdb), &renameAudits{})
			ids := map[string]shared.ID{}
			for _, name := range c.stored {
				id := shared.MustIDFromString(r.put(t, storedRepo{name: name, web: "https://" + name}))
				if _, err := r.db.ExecContext(ctx, `UPDATE asset_repositories SET full_name = 'acme/shop' WHERE asset_id = $1`, id.String()); err != nil {
					t.Fatal(err)
				}
				if _, err := r.db.ExecContext(ctx, `INSERT INTO repository_branches (repository_id, name, is_default, default_source) VALUES ($1, 'main', true, $2)`,
					id.String(), string(branch.DefaultSourceProvider)); err != nil {
					t.Fatal(err)
				}
				ids[name] = id
			}
			ev := &integration.GitHubPushEvent{Branch: "main", After: "abc123", RepoFullName: "acme/shop", DefaultBranch: "trunk", Host: c.host}
			if _, err := svc.HandleGitHubPush(ctx, r.tenant, ev); err != nil {
				t.Fatal(err)
			}
			for name, id := range ids {
				want, commit := "main", ""
				if name == c.moved {
					want, commit = "trunk", "abc123"
				}
				if names, err := branches.DefaultBranchNames(ctx, id); err != nil || len(names) != 1 || names[0] != want {
					t.Errorf("%s: default branch %v (%v), want %s", name, names, err, want)
				}
				if b, err := branches.GetByName(ctx, id, "main"); err != nil || b.LastCommitSHA() != commit {
					t.Errorf("%s: the last commit of main is wrong (%v)", name, err)
				}
			}
		})
	}
}
