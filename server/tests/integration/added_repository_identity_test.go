package integration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// An added repository is the stored one only by its id or its full path at
// the same code host: an equal short name is another group's repository.

func repoRequest(host, path, id string) map[string]any {
	short := path
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			short = path[i+1:]
			break
		}
	}
	return map[string]any{"name": short, "full_name": path, "provider": "gitlab", "external_id": id, "repo_id": id,
		"web_url": "https://" + host + "/" + path, "clone_url": "https://" + host + "/" + path + ".git"}
}

type storedRepo struct{ name, full, id, web string }

func (r *givenRig) stored(t *testing.T, id any) (s storedRepo) {
	t.Helper()
	if err := r.db.QueryRowContext(context.Background(), `SELECT a.name, COALESCE(x.full_name, ''), COALESCE(x.repo_id, ''), COALESCE(x.web_url, '')
		FROM assets a JOIN asset_repositories x ON x.asset_id = a.id WHERE a.id = $1`, id).Scan(&s.name, &s.full, &s.id, &s.web); err != nil {
		t.Fatal(err)
	}
	return s
}

// bare stores a repository known by a name alone, as older reports left it.
func (r *givenRig) bare(t *testing.T, name string) shared.ID {
	t.Helper()
	a, err := asset.NewAssetWithTenant(r.tenant, name, asset.AssetTypeRepository, asset.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	if err := postgres.NewAssetRepository(r.db).Create(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(context.Background(), `INSERT INTO asset_repositories (asset_id, full_name) VALUES ($1, '') ON CONFLICT (asset_id) DO UPDATE SET full_name = ''`, a.ID().String()); err != nil {
		t.Fatal(err)
	}
	return a.ID()
}

func TestAddedRepository_AnotherOneStaysAnother(t *testing.T) {
	const host = "gitlab.example.com"
	for _, c := range []struct{ name, host, path, id string }{
		{"another group", host, "other/shop", "4712"},
		{"the same path and number on another host", "git.example.org", "acme/shop", "4711"},
		{"a path that ends the same", host, "group/acme/shop", "4713"},
		{"the same number at another port", host + ":8443", "other/store", "4711"},
		{"the same path and number at another port", host + ":8443", "acme/shop", "4711"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newGivenRig(t)
			first := r.mustAdd(t, repoRequest(host, "acme/shop", "4711"))["id"]
			before := r.stored(t, first)
			second := r.mustAdd(t, repoRequest(c.host, c.path, c.id))["id"]
			if second == first {
				t.Fatal("the second repository landed on the first")
			}
			if now := r.stored(t, first); now != before {
				t.Errorf("the first repository changed from %+v to %+v", before, now)
			}
			name := host + "/" + c.path // the port only when the name is taken
			if c.path == "acme/shop" || c.host == "git.example.org" {
				name = c.host + "/" + c.path
			}
			if got := r.stored(t, second); got.name != name || got.full != c.path || got.id != c.id {
				t.Errorf("the second is stored as %+v", got)
			}
			// In the other order too.
			if again := r.mustAdd(t, repoRequest(host, "acme/shop", "4711"))["id"]; again != first {
				t.Error("adding the first again made another asset")
			}
		})
	}
}

// Two self-hosted servers number their repositories alike; the first one is
// stored without an address.
func TestAddedRepository_TheSameIDAtAnotherServer(t *testing.T) {
	r := newGivenRig(t)
	first := r.mustAdd(t, map[string]any{"name": "shop", "full_name": "acme/shop", "provider": "gitlab", "external_id": "42", "repo_id": "42",
		"clone_url": "", "default_branch": "develop", "default_branch_source": "code_host"})["id"]
	acme := r.repo
	request := repoRequest("git.example.org", "other/shop", "42")
	request["default_branch"], request["default_branch_source"] = "trunk", "code_host"
	if other := r.mustAdd(t, request)["id"]; other == first {
		t.Fatal("adding other/shop landed on acme/shop")
	}
	r.wantDefault(t, "trunk", "provider")
	r.repo = acme
	r.wantDefault(t, "develop", "provider")
}

// A repository added before it was named host/path keeps its short name and
// takes nobody else's place.
func TestAddedRepository_StoredByItsShortName(t *testing.T) {
	r := newGivenRig(t)
	first := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))["id"]
	if _, err := r.db.ExecContext(context.Background(), `UPDATE assets SET name = 'shop' WHERE id = $1`, first); err != nil {
		t.Fatal(err)
	}
	if other := r.mustAdd(t, repoRequest("gitlab.example.com", "other/shop", "4712"))["id"]; other == first {
		t.Error("other/shop landed on acme/shop")
	}
	if again := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))["id"]; again != first {
		t.Error("acme/shop is stored twice")
	}
	if got := r.stored(t, first); got.name != "shop" || got.full != "acme/shop" {
		t.Errorf("stored as %+v, want its own name and path", got)
	}
}

func TestAddedRepository_ABareShortName(t *testing.T) {
	t.Run("the only one", func(t *testing.T) {
		r := newGivenRig(t)
		id := r.bare(t, "shop")
		if got := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))["id"]; got != id.String() {
			t.Fatal("not adopted")
		}
		if got := r.stored(t, id.String()); got.name != "shop" || got.full != "acme/shop" || got.id != "4711" {
			t.Errorf("stored as %+v", got)
		}
	})
	for name, change := range map[string]string{
		"with an id":      `UPDATE asset_repositories SET repo_id = '9' WHERE asset_id = $1`,
		"with an address": `UPDATE asset_repositories SET ssh_url = 'git@git.example.org:x/shop.git' WHERE asset_id = $1`,
		"with an owner":   `UPDATE asset_repositories SET full_name = 'x/shop' WHERE asset_id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newGivenRig(t)
			id := r.bare(t, "shop")
			if _, err := r.db.ExecContext(context.Background(), change, id.String()); err != nil {
				t.Fatal(err)
			}
			if got := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))["id"]; got == id.String() {
				t.Error("taken over")
			}
		})
	}
}

// A repository deleted and made again at the host has the same path and a
// new id: one asset, its id stays, the history says it once.
func TestAddedRepository_AnotherIDAtTheHost(t *testing.T) {
	r := newGivenRig(t)
	first := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))["id"]
	entries := func() int {
		return r.count(`SELECT count(*) FROM asset_change_events WHERE asset_id = $1 AND attribute = 'repository_id' AND old_value = '4711'`, first)
	}
	for _, id := range []string{"4799", "4799", "4711", "4799"} {
		if got := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", id))["id"]; got != first {
			t.Fatalf("id %s: another asset", id)
		}
	}
	if got := r.stored(t, first); got.id != "4711" {
		t.Errorf("the stored id is now %s", got.id)
	}
	if n := entries(); n != 1 {
		t.Errorf("%d entries, want one for the new id", n)
	}
	identity := postgres.NewRepositoryIdentityRepository(r.db)
	id, _ := first.(string)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if err := identity.StampRepositoryIdentity(context.Background(), r.tenant, shared.MustIDFromString(id), "gitlab.example.com", "acme/shop", "4800"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := entries(); n != 2 {
		t.Errorf("%d entries after six jobs with a second new id, want two", n)
	}
}

// The sync dialog marks what is stored by id or full path at that host only.
func TestAddedRepository_ListSaysWhatIsStored(t *testing.T) {
	r := newGivenRig(t)
	r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))
	r.bare(t, "tool")
	list := []assetapp.HostRepository{
		{ID: "4711", FullName: "acme/shop", WebURL: "https://gitlab.example.com/acme/shop"},
		{ID: "4711", FullName: "moved/store", WebURL: "https://gitlab.example.com/moved/store"},
		{ID: "4799", FullName: "acme/shop", WebURL: "https://gitlab.example.com/acme/shop"},
		{ID: "4712", FullName: "other/shop", WebURL: "https://gitlab.example.com/other/shop"},
		{ID: "4711", FullName: "acme/shop", WebURL: "https://git.example.org/acme/shop"},
		{ID: "4720", FullName: "acme/tool", WebURL: "https://gitlab.example.com/acme/tool"},
		{ID: "4711", FullName: "acme/shop", WebURL: "https://gitlab.example.com:8443/acme/shop"},
		{ID: "4711", FullName: "other/store", WebURL: "https://gitlab.example.com:8443/other/store"},
		{Provider: "bitbucket", ID: "4711", FullName: "other/store", WebURL: "https://gitlab.example.com/other/store"},
	}
	want := []bool{true, true, true, false, false, false, false, false, false}
	admin := context.WithValue(context.Background(), middleware.IsAdminKey, true)
	got, err := r.svc.StoredRepositories(admin, r.tenant, list)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("stored %v (%v), want %v", got, err, want)
	}
	if got, err = r.svc.StoredRepositories(admin, r.other, list); err != nil || slices.Contains(got, true) {
		t.Errorf("another organization sees %v (%v)", got, err)
	}
	member := context.WithValue(context.Background(), middleware.UserIDKey, shared.NewID().String())
	if got, err = r.svc.StoredRepositories(member, r.tenant, list); err != nil || slices.Contains(got, true) {
		t.Errorf("a member without access sees %v (%v)", got, err)
	}
}

// A request without an address does not say which server it means: it finds
// the only repository of that path, but does not move its default branch.
func TestAddedRepository_WithoutAnAddress(t *testing.T) {
	r := newGivenRig(t)
	request := repoRequest("gitlab.example.com", "acme/shop", "4711")
	request["default_branch"], request["default_branch_source"] = "develop", "code_host"
	first := r.mustAdd(t, request)["id"]
	for _, key := range []string{"web_url", "clone_url"} {
		request[key] = ""
	}
	request["default_branch"] = "trunk"
	out := r.mustAdd(t, request)
	if out["id"] != first {
		t.Fatal("stored twice")
	}
	if shownDefault(out) != "develop" {
		t.Errorf("the answer names %q", shownDefault(out))
	}
	r.wantDefault(t, "develop", "provider")
}

// Several requests for one repository at once, more than once. A guard: the
// unique name of an asset refused a second one before too. The moments that
// went wrong are in TestAddedRepository_OvertakenByAnotherAdd.
func TestAddedRepository_TwiceAtOnce(t *testing.T) {
	r := newGivenRig(t)
	const repositories = 5
	for n := range repositories {
		path := fmt.Sprintf("acme/shop%d", n)
		var wg sync.WaitGroup
		for range 6 {
			wg.Go(func() {
				body := repoRequest("gitlab.example.com", path, fmt.Sprint(4711+n))
				body["criticality"] = "medium"
				if code, out := r.call(t, r.tenant, r.assets.CreateRepository, http.MethodPost, "", body); code != http.StatusCreated {
					t.Errorf("%s: %d %v", path, code, out)
				}
			})
		}
		wg.Wait()
	}
	if n := r.count(`SELECT count(*) FROM assets a JOIN asset_repositories x ON x.asset_id = a.id
		WHERE a.tenant_id = $1 AND a.asset_type = 'repository' AND a.deleted_at IS NULL`, r.tenant.String()); n != repositories {
		t.Errorf("%d repositories, want %d", n, repositories)
	}
}

// looked finds stored repositories, but the first answer arrives late:
// another request was stored after the look.
type looked struct {
	assetapp.RepositoryIdentity
	meanwhile func()
}

func (l looked) RepositoryCandidates(ctx context.Context, tenant shared.ID, ids, names []string) ([]asset.RepositoryCandidate, error) {
	found, err := l.RepositoryIdentity.RepositoryCandidates(ctx, tenant, ids, names)
	l.meanwhile()
	return found, err
}

// lookedExtension is the same for the extension of a stored asset.
type lookedExtension struct {
	asset.RepositoryExtensionRepository
	meanwhile func()
}

func (l lookedExtension) GetByAssetID(ctx context.Context, id shared.ID) (*asset.RepositoryExtension, error) {
	ext, err := l.RepositoryExtensionRepository.GetByAssetID(ctx, id)
	l.meanwhile()
	return ext, err
}

// Two requests add one repository, the second one whole while the first one
// is between looking and storing: both get the same asset.
func TestAddedRepository_OvertakenByAnotherAdd(t *testing.T) {
	const host, path, id = "gitlab.example.com", "acme/shop", "4711"
	for _, c := range []struct {
		name string
		set  func(t *testing.T, r *givenRig, meanwhile func())
	}{
		{"after the look for the repository", func(_ *testing.T, r *givenRig, meanwhile func()) {
			r.svc.SetRepositoryIdentity(looked{postgres.NewRepositoryIdentityRepository(r.db), meanwhile})
		}},
		{"after the look for its extension", func(t *testing.T, r *givenRig, meanwhile func()) {
			a, err := asset.NewAssetWithTenant(r.tenant, host+"/"+path, asset.AssetTypeRepository, asset.CriticalityMedium)
			if err != nil {
				t.Fatal(err)
			}
			if err := postgres.NewAssetRepository(r.db).Create(context.Background(), a); err != nil {
				t.Fatal(err)
			}
			if n := r.count(`SELECT count(*) FROM asset_repositories WHERE asset_id = $1`, a.ID().String()); n != 0 {
				t.Fatal("the asset has an extension already")
			}
			r.svc.SetRepositoryExtensionRepository(lookedExtension{postgres.NewRepositoryExtensionRepository(r.db), meanwhile})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newGivenRig(t)
			var (
				once   sync.Once
				second any
			)
			c.set(t, r, func() {
				once.Do(func() { second = r.beside().mustAdd(t, repoRequest(host, path, id))["id"] })
			})
			code, out := r.add(t, repoRequest(host, path, id))
			if second == nil {
				t.Fatal("the second request never ran")
			}
			if code != http.StatusCreated || out["id"] != second {
				t.Errorf("the first request: %d %v, want the asset of the second one", code, out)
			}
			if n := r.count(`SELECT count(*) FROM assets WHERE tenant_id = $1 AND asset_type = 'repository' AND deleted_at IS NULL`, r.tenant.String()); n != 1 {
				t.Errorf("%d repositories, want 1", n)
			}
		})
	}
}

// overtaken stores another extension of the same asset just before the one it
// is asked to store, as a report of the new asset does.
type overtaken struct {
	asset.RepositoryExtensionRepository
}

func (o overtaken) Create(ctx context.Context, ext *asset.RepositoryExtension) error {
	other, err := asset.NewRepositoryExtension(ext.AssetID(), ext.FullName(), asset.RepoVisibilityPrivate)
	if err != nil {
		return err
	}
	if err := o.RepositoryExtensionRepository.Create(ctx, other); err != nil {
		return err
	}
	return o.RepositoryExtensionRepository.Create(ctx, ext)
}

// A new asset somebody else reported to meanwhile is in use and stays.
func TestAddedRepository_OvertakenByAReport(t *testing.T) {
	r := newGivenRig(t)
	r.svc.SetRepositoryExtensionRepository(overtaken{postgres.NewRepositoryExtensionRepository(r.db)})
	id := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))["id"]
	if n := r.count(`SELECT count(*) FROM assets WHERE id = $1 AND deleted_at IS NULL`, id); n != 1 {
		t.Error("the asset is gone")
	}
	if got := r.stored(t, id); got.id != "4711" || got.web != "https://gitlab.example.com/acme/shop" {
		t.Errorf("stored %+v, want the id and address of the request", got)
	}
}

// leaving stores the extension, but the caller is gone by then.
type leaving struct {
	asset.RepositoryExtensionRepository
	leave func()
}

func (l leaving) Create(ctx context.Context, ext *asset.RepositoryExtension) error {
	l.leave()
	return l.RepositoryExtensionRepository.Create(ctx, ext)
}

// A request that ends once the asset is stored still stores all of it.
func TestAddedRepository_CanceledHalfwayIsStoredWhole(t *testing.T) {
	r := newGivenRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.svc.SetRepositoryExtensionRepository(leaving{postgres.NewRepositoryExtensionRepository(r.db), cancel})
	a, _, err := r.svc.CreateRepositoryAsset(ctx, assetapp.CreateRepositoryAssetInput{TenantID: r.tenant.String(), Name: "shop",
		FullName: "acme/shop", WebURL: "https://gitlab.example.com/acme/shop", Criticality: "medium", DefaultBranch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	r.repo = a.ID()
	r.wantDefault(t, "main", "admin")
}

// late fails to set the default branch, after somebody else had the time to
// find the new asset.
type late struct {
	branch.Repository
	meanwhile func()
}

func (l late) GetDefaultBranch(context.Context, shared.ID) (*branch.Branch, error) {
	l.meanwhile()
	return nil, errors.New("no answer from the database")
}

// Another request found the new asset before the first one failed: it stays,
// with what the other one stored.
func TestAddedRepository_AFailedDefaultBranchDeletesNothing(t *testing.T) {
	r := newGivenRig(t)
	other := r.beside()
	request := repoRequest("gitlab.example.com", "acme/shop", "4711")
	request["default_branch"] = "main"
	var id any
	r.svc.SetBranchRepository(late{r.store, func() { id = other.mustAdd(t, request)["id"] }})
	if code, out := r.add(t, request); code < 500 {
		t.Fatalf("the first request: %d %v, want its error", code, out)
	}
	if n := r.count(`SELECT count(*) FROM assets WHERE id = $1 AND deleted_at IS NULL`, id); n != 1 {
		t.Fatal("the asset the other request got is gone")
	}
	r.repo = other.repo
	r.wantDefault(t, "main", "admin")
}

func TestAddedRepository_AnotherOrganizationHasItsOwn(t *testing.T) {
	r := newGivenRig(t)
	first := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))["id"]
	body := repoRequest("gitlab.example.com", "acme/shop", "4711")
	body["criticality"] = "medium"
	code, out := r.call(t, r.other, r.assets.CreateRepository, http.MethodPost, "", body)
	if code != http.StatusCreated || out["id"] == first {
		t.Errorf("%d, same asset: %v", code, out["id"] == first)
	}
}

// Pipelines report on their own repository after both were added.
func TestAddedRepository_PipelinesReportOnTheirOwn(t *testing.T) {
	r := newGivenRig(t)
	r.svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(r.db))
	first := r.mustAdd(t, repoRequest("github.com", "acme/shop", "4711"))["id"]
	second := r.mustAdd(t, repoRequest("github.com", "other/shop", "4712"))["id"]
	for _, p := range []struct {
		owner, id, rule string
		want            any
	}{{"acme", "4711", "go.first", first}, {"other", "4712", "go.second", second}} {
		cfg := r.trustFor(r.tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{p.owner}})
		path := p.owner + "/shop"
		j := opened(t)(r.exchangeWith(r.tenant, r.idp.sign(t, map[string]any{
			"iss": cirun.GitHubIssuer, "aud": cfg.Audience, "sub": "repo:" + path + ":ref:refs/heads/main",
			"repository": path, "repository_id": p.id, "repository_owner": p.owner, "repository_owner_id": "88",
			"actor": "dev", "run_attempt": "1", "workflow_ref": path + "/.github/workflows/scan.yml@refs/heads/main",
		}, map[string]any{"jti": shared.NewID().String(), "ref": "refs/heads/main", "event_name": "push",
			"sha": "5555555555555555555555555555555555555555", "run_id": p.id}), nil))
		rep := ciReport("github.com/"+path, odFinding(p.rule, 2))
		rep.Tool, rep.Metadata.GeneratedAt = toolWith("1.0.0", rulesA), time.Now().UTC()
		if resp, up := r.upload(j.id, j.tok, rep); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("upload: %d %v", resp.StatusCode, up)
		}
		r.judge(t, j)
		var on string
		if err := r.db.QueryRowContext(context.Background(), `SELECT asset_id FROM findings WHERE tenant_id = $1 AND rule_id = $2`, r.tenant.String(), p.rule).Scan(&on); err != nil {
			t.Fatal(err)
		}
		if on != p.want {
			t.Errorf("the finding of %s is stored on another repository", path)
		}
	}
	if a, b := r.stored(t, first), r.stored(t, second); a.name != "github.com/acme/shop" || b.name != "github.com/other/shop" {
		t.Errorf("names after the pipelines: %q and %q", a.name, b.name)
	}
}

// Jobs that bring the same new id at the same moment write one entry: all of
// them are held at the repository's row, so none has seen another's entry
// when it starts to wait.
func TestAddedRepository_JobsAtTheSameMomentWriteOneEntry(t *testing.T) {
	const jobs = 6
	r := newGivenRig(t)
	id, _ := r.mustAdd(t, repoRequest("gitlab.example.com", "acme/shop", "4711"))["id"].(string)
	assetID := shared.MustIDFromString(id)
	identity := postgres.NewRepositoryIdentityRepository(r.db)
	entries := func() int {
		return r.count(`SELECT count(*) FROM asset_change_events WHERE asset_id = $1 AND attribute = 'repository_id'`, id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Another organization naming this asset changes nothing.
	if err := identity.StampRepositoryIdentity(ctx, r.other, assetID, "gitlab.example.com", "acme/shop", "4900"); err != nil {
		t.Fatal(err)
	}
	if n := entries(); n != 0 {
		t.Fatalf("%d entries written for another organization", n)
	}

	holder, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	var pid int
	if err := holder.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM asset_repositories WHERE asset_id = $1 FOR UPDATE`, id).Scan(&pid); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range jobs {
		wg.Go(func() {
			if err := identity.StampRepositoryIdentity(ctx, r.tenant, assetID, "gitlab.example.com", "acme/shop", "4800"); err != nil {
				t.Error(err)
			}
		})
	}
	// The first waiter waits for the holder, the others behind it.
	const waiting = `WITH RECURSIVE w(pid) AS (
			SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
			UNION
			SELECT a.pid FROM pg_stat_activity a, w WHERE w.pid = ANY(pg_blocking_pids(a.pid)))
		SELECT count(*) FROM w`
	for r.count(waiting, pid) < jobs {
		if ctx.Err() != nil {
			t.Fatal("the jobs did not all reach the repository's row")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if n := entries(); n != 1 {
		t.Errorf("%d entries after %d jobs at once, want one", n, jobs)
	}
}
