package integration_test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/infra/scm"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type storedRepo struct{ name, repoID, web, ssh string }

// importRig imports repositories into a tenant of its own.
type importRig struct {
	db     *sql.DB
	svc    *integration.IntegrationService
	tenant shared.ID
}

func newImportRig(t *testing.T) *importRig {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	r := &importRig{db: db, tenant: shared.NewID()}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`,
		r.tenant.String(), "t-"+r.tenant.String()); err != nil {
		t.Fatal(err)
	}
	pdb := &postgres.DB{DB: db}
	r.svc = integration.NewIntegrationService(nil, nil, nil, logger.NewNop())
	r.svc.SetRepoImportRepos(postgres.NewAssetRepository(pdb), postgres.NewRepositoryExtensionRepository(pdb), nil)
	r.svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(pdb), &renameAudits{})
	return r
}

func (r *importRig) load(t *testing.T, server, id, full string) bool {
	t.Helper()
	created, err := r.svc.UpsertRepositoryAssetForTest(context.Background(), r.tenant,
		scm.Repository{ID: id, FullName: full, DefaultBranch: "main", HTMLURL: server + "/" + full, CloneURL: server + "/" + full + ".git"})
	if err != nil {
		t.Fatalf("import %s from %s: %v", full, server, err)
	}
	return created
}

func (r *importRig) put(t *testing.T, s storedRepo) string {
	t.Helper()
	ctx, id := context.Background(), shared.NewID().String()
	if _, err := r.db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status)
		VALUES ($1, $2, $3, 'repository', 'medium', 'active')`, id, r.tenant.String(), s.name); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(ctx, `INSERT INTO asset_repositories (asset_id, repo_id, full_name, web_url, ssh_url, visibility)
		VALUES ($1, NULLIF($2, ''), $3, NULLIF($4, ''), NULLIF($5, ''), 'private') ON CONFLICT (asset_id) DO UPDATE
		SET repo_id = EXCLUDED.repo_id, full_name = EXCLUDED.full_name, web_url = EXCLUDED.web_url, ssh_url = EXCLUDED.ssh_url`,
		id, s.repoID, s.name, s.web, s.ssh); err != nil {
		t.Fatal(err)
	}
	return id
}

func (r *importRig) all(t *testing.T) map[string]storedRepo {
	t.Helper()
	rows, err := r.db.QueryContext(context.Background(), `SELECT a.id, a.name, COALESCE(x.repo_id, ''), COALESCE(x.web_url, ''), COALESCE(x.ssh_url, '')
		FROM assets a JOIN asset_repositories x ON x.asset_id = a.id WHERE a.tenant_id = $1`, r.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]storedRepo{}
	for rows.Next() {
		var id string
		var s storedRepo
		if err := rows.Scan(&id, &s.name, &s.repoID, &s.web, &s.ssh); err != nil {
			t.Fatal(err)
		}
		out[id] = s
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A code host on a port of its own. Two of them on one machine number their
// repositories alike.
func TestRepositoryImport_ServerOnItsOwnPort(t *testing.T) {
	const at8443, at3000 = "https://git.example.com:8443", "https://git.example.com:3000"
	t.Run("CI reported it first", func(t *testing.T) {
		r := newImportRig(t)
		want := storedRepo{"git.example.com:8443/acme/shop", "42", at8443 + "/acme/shop", "ssh://git@git.example.com:2222/acme/shop.git"}
		id := r.put(t, want)
		if r.load(t, at8443, "42", "acme/shop") {
			t.Error("stored a second time")
		}
		if got := r.all(t); len(got) != 1 || got[id] != want {
			t.Errorf("stored %+v, want %+v with its SSH address", got, want)
		}
	})
	for _, name := range []string{"git.example.com/acme/shop", "acme/shop"} {
		t.Run("imported before as "+name, func(t *testing.T) {
			r := newImportRig(t)
			id := r.put(t, storedRepo{name: name})
			if r.load(t, at8443, "42", "acme/shop") {
				t.Error("stored a second time")
			}
			if got := r.all(t); len(got) != 1 || got[id] != (storedRepo{name: name, repoID: "42", web: at8443 + "/acme/shop"}) {
				t.Errorf("stored %+v", got)
			}
		})
	}
	t.Run("two servers on one host", func(t *testing.T) {
		r := newImportRig(t)
		for range 2 {
			r.load(t, at8443, "42", "acme/shop")
			r.load(t, at3000, "42", "acme/shop")
			r.load(t, at3000, "43", "other/shop")
		}
		ids := map[string]string{}
		for _, s := range r.all(t) {
			ids[s.name] = s.repoID
		}
		if len(ids) != 3 || ids["git.example.com/acme/shop"] != "42" || ids["git.example.com:3000/acme/shop"] != "42" ||
			ids["git.example.com/other/shop"] != "43" {
			t.Errorf("stored %v", ids)
		}
	})
	t.Run("renamed at the host", func(t *testing.T) {
		r := newImportRig(t)
		r.load(t, at8443, "42", "acme/shop")
		r.load(t, at8443, "42", "acme/store")
		got := r.all(t)
		if len(got) != 1 {
			t.Errorf("%d assets, want one", len(got))
		}
		for _, s := range got {
			if s.name != "git.example.com/acme/store" {
				t.Errorf("named %s", s.name)
			}
		}
	})
	t.Run("the server with the usual port comes second", func(t *testing.T) {
		r := newImportRig(t)
		for range 2 {
			r.load(t, at8443, "42", "acme/shop")
			r.load(t, "https://git.example.com", "42", "acme/shop")
		}
		names := map[string]string{}
		for _, s := range r.all(t) {
			names[s.name] = s.web
		}
		if len(names) != 2 || names["git.example.com/acme/shop"] != at8443+"/acme/shop" || names["git.example.com:443/acme/shop"] != "https://git.example.com/acme/shop" {
			t.Errorf("stored %v", names)
		}
	})
	t.Run("the usual port written out", func(t *testing.T) {
		r := newImportRig(t)
		r.load(t, "https://git.example.com", "42", "acme/shop")
		if r.load(t, "https://git.example.com:443", "42", "acme/shop") || len(r.all(t)) != 1 {
			t.Errorf("stored %+v", r.all(t))
		}
	})
}

// The same path on two hosts is two repositories: importing one leaves the
// other as it is.
func TestRepositoryImport_AnotherHostIsNotOverwritten(t *testing.T) {
	r := newImportRig(t)
	want := storedRepo{name: "gitlab.example.com/acme/shop", repoID: "7", web: "https://gitlab.example.com/acme/shop"}
	r.load(t, "https://gitlab.example.com", "7", "acme/shop")
	if !r.load(t, "https://github.com", "42", "acme/shop") {
		t.Error("landed on the repository of the other host")
	}
	kept := false
	got := r.all(t)
	for _, s := range got {
		kept = kept || s == want
	}
	if len(got) != 2 || !kept {
		t.Errorf("stored %+v, want two with %+v unchanged", got, want)
	}
}

// A code host that lists no SSH address does not empty the stored one.
func TestRepositoryImport_KeepsStoredAddresses(t *testing.T) {
	r := newImportRig(t)
	want := storedRepo{"github.com/acme/shop", "42", "https://github.com/acme/shop", "git@github.com:acme/shop.git"}
	id := r.put(t, want)
	r.load(t, "https://github.com", "42", "acme/shop")
	if got := r.all(t); len(got) != 1 || got[id] != want {
		t.Errorf("stored %+v, want %+v", got, want)
	}
}

// asked counts the lookups by name, which read every repository of the tenant.
type asked struct {
	*postgres.RepositoryIdentityRepository
	byName *int
}

func (a asked) RepositoryCandidates(ctx context.Context, tenantID shared.ID, repoIDs, names []string) ([]asset.RepositoryCandidate, error) {
	if len(names) > 0 {
		*a.byName++
	}
	return a.RepositoryIdentityRepository.RepositoryCandidates(ctx, tenantID, repoIDs, names)
}

// A sync finds a repository stored with its id by the id alone; the same id at
// another server is still another repository.
func TestRepositoryImport_KnownIDReadsNoNames(t *testing.T) {
	r, byName := newImportRig(t), 0
	r.svc.SetRepositoryIdentity(asked{postgres.NewRepositoryIdentityRepository(&postgres.DB{DB: r.db}), &byName}, &renameAudits{})
	const here, other = "https://git.example.com:8443", "https://git.example.org"
	if !r.load(t, here, "42", "acme/shop") || !r.load(t, other, "42", "acme/shop") {
		t.Fatal("two servers, want two repositories")
	}
	byName = 0
	for range 2 {
		if r.load(t, here, "42", "acme/shop") || r.load(t, other, "42", "acme/shop") || r.load(t, here, "42", "acme/store") {
			t.Fatal("stored again")
		}
	}
	if byName != 0 {
		t.Errorf("%d lookups by name for repositories stored with their id, want none", byName)
	}
	if got := r.all(t); len(got) != 2 {
		t.Errorf("stored %+v, want two", got)
	}
}

// namesToo answers no lookup by id alone, so that the full lookup decides.
type namesToo struct {
	*postgres.RepositoryIdentityRepository
}

func (n namesToo) RepositoryCandidates(ctx context.Context, tenantID shared.ID, repoIDs, names []string) ([]asset.RepositoryCandidate, error) {
	if len(names) == 0 {
		return nil, nil
	}
	return n.RepositoryIdentityRepository.RepositoryCandidates(ctx, tenantID, repoIDs, names)
}

// The id names a stored repository only in the same organization, on the same
// kind of code host and at the same server, whatever its status, and never a
// deleted one. The lookup by id alone and the full one agree. The repository
// has another path by now, so only its id can find it.
func TestRepositoryImport_WhatAnIDNames(t *testing.T) {
	const update = `UPDATE assets SET `
	for _, tc := range []struct {
		name, server, set string
		otherTenant, want bool
	}{
		{name: "the same", server: "https://git.example.com", set: update + `provider = 'gitlab' WHERE id = $1`, want: true},
		{name: "stored without a provider", server: "https://git.example.com", want: true},
		{name: "archived", server: "https://git.example.com", set: update + `status = 'archived' WHERE id = $1`, want: true},
		{name: "deleted", server: "https://git.example.com", set: update + `deleted_at = now() WHERE id = $1`},
		{name: "another organization", server: "https://git.example.com", otherTenant: true},
		{name: "another provider", server: "https://git.example.com", set: update + `provider = 'github' WHERE id = $1`},
		{name: "another host", server: "https://git.example.org"},
		{name: "another port", server: "https://git.example.com:8443"},
	} {
		for _, full := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, full lookup %v", tc.name, full), func(t *testing.T) {
				r := newImportRig(t)
				if full {
					r.svc.SetRepositoryIdentity(namesToo{postgres.NewRepositoryIdentityRepository(&postgres.DB{DB: r.db})}, &renameAudits{})
				}
				holder := r
				if tc.otherTenant {
					holder = newImportRig(t)
				}
				stored := holder.put(t, storedRepo{"git.example.com/acme/old", "42", "https://git.example.com/acme/old", ""})
				if tc.set != "" {
					if _, err := r.db.ExecContext(context.Background(), tc.set, stored); err != nil {
						t.Fatal(err)
					}
				}
				state := func() (s string) {
					if err := r.db.QueryRowContext(context.Background(), `SELECT concat_ws(' ', a.tenant_id, a.status, a.deleted_at, a.provider)
						FROM assets a WHERE a.id = $1`, stored).Scan(&s); err != nil {
						t.Fatal(err)
					}
					return s
				}
				before := state()
				id, created, err := r.svc.UpsertRepositoryAssetFromForTest(context.Background(), r.tenant, asset.ProviderGitLab,
					scm.Repository{ID: "42", FullName: "acme/shop", DefaultBranch: "main", HTMLURL: tc.server + "/acme/shop", CloneURL: tc.server + "/acme/shop.git"})
				if err != nil {
					t.Fatal(err)
				}
				if found := id.String() == stored; found != tc.want || created == tc.want {
					t.Errorf("found the stored one %v, created %v, want found %v", found, created, tc.want)
				}
				if after := state(); after != before {
					t.Errorf("the stored one is now %q, was %q", after, before)
				}
				if name := holder.all(t)[stored].name; !tc.want && name != "git.example.com/acme/old" {
					t.Errorf("the stored one is now named %q", name)
				}
			})
		}
	}
}
