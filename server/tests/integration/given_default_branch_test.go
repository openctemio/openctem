package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// The default branch named with a repository is used, not only shown
// (docs/architecture/branch-only-findings.md, "Which branch is the
// default"). A name an API caller sends is a person's choice; a name passed
// on from the code host is the code host's and never replaces one.

type givenRig struct {
	*defaultRig
	svc    *assetapp.AssetService
	assets *handler.AssetHandler
	store  *postgres.BranchRepository
}

func newGivenRig(t *testing.T) *givenRig {
	t.Helper()
	r := &givenRig{defaultRig: &defaultRig{ciRuleRig: newCIRuleRig(t)}}
	log := logger.NewNop()
	svc := assetapp.NewAssetService(postgres.NewAssetRepository(r.db), log)
	svc.SetRepositoryExtensionRepository(postgres.NewRepositoryExtensionRepository(r.db))
	svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(r.db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, log))
	r.store = postgres.NewBranchRepository(r.db)
	svc.SetBranchRepository(r.store)
	r.svc, r.assets = svc, handler.NewAssetHandler(svc, validator.New(), log)
	return r
}

func (r *givenRig) call(t *testing.T, tenant shared.ID, h http.HandlerFunc, method, id string, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, tenant.String())
	ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
	req := httptest.NewRequestWithContext(ctx, method, "/", bytes.NewReader(raw))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	h(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// add is POST /assets/repository, as an API caller sends it; extra is laid
// over the request.
func (r *givenRig) add(t *testing.T, extra map[string]any) (int, map[string]any) {
	t.Helper()
	body := map[string]any{"name": defaultRepoName, "full_name": "acme/api", "criticality": "medium", "provider": "github",
		"clone_url": "https://github.com/acme/api.git"}
	for k, v := range extra {
		body[k] = v
	}
	code, out := r.call(t, r.tenant, r.assets.CreateRepository, http.MethodPost, "", body)
	if id, _ := out["id"].(string); code == http.StatusCreated && id != "" {
		r.repo = shared.MustIDFromString(id)
	}
	return code, out
}

func (r *givenRig) mustAdd(t *testing.T, extra map[string]any) map[string]any {
	t.Helper()
	code, out := r.add(t, extra)
	if code != http.StatusCreated {
		t.Fatalf("add: %d %v", code, out)
	}
	return out
}

// hostNames is the code host naming the default branch, as an import, a
// webhook or the connection does.
func (r *givenRig) hostNames(t *testing.T, name string) {
	t.Helper()
	ctx := context.Background()
	b, err := r.store.GetByName(ctx, r.repo, name)
	if err != nil {
		if b, err = branch.NewBranch(r.repo, name, branch.TypeOther); err != nil {
			t.Fatal(err)
		}
		if err := r.store.Create(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.store.ReplaceDefaultBranch(ctx, r.repo, b.ID(), branch.DefaultSourceProvider); err != nil {
		t.Fatal(err)
	}
}

func shownDefault(out map[string]any) string {
	if ext, ok := out["repository"].(map[string]any); ok {
		out = ext
	}
	s, _ := out["default_branch"].(string)
	return s
}

func TestGivenDefault_AnAPICallersNameIsAPersonsChoice(t *testing.T) {
	r := newGivenRig(t)
	out := r.mustAdd(t, map[string]any{"default_branch": "develop"})
	if shownDefault(out) != "develop" {
		t.Errorf("the answer names %q", shownDefault(out))
	}
	r.wantDefault(t, "develop", "admin")
	r.push(t, "develop", odFinding("go.fixed", 1))
	r.push(t, "develop")
	r.want(t, "fixed on the default branch", "go.fixed", false)
	r.push(t, "main", odFinding("go.side", 2))
	r.wantDefault(t, "develop", "admin")
	if n := r.history(t); n != 1 {
		t.Errorf("%d entries in the repository's history, want one", n)
	}
	r.hostNames(t, "main")
	r.wantDefault(t, "develop", "admin")
}

func (r *givenRig) wantDefault(t *testing.T, name, source string) {
	t.Helper()
	var names, sources string
	if err := r.db.QueryRowContext(context.Background(), `SELECT COALESCE(string_agg(name, ',' ORDER BY name), ''), COALESCE(string_agg(COALESCE(default_source, 'nobody'), ',' ORDER BY name), '')
		FROM repository_branches WHERE repository_id = $1 AND is_default`, r.repo.String()).Scan(&names, &sources); err != nil {
		t.Fatal(err)
	}
	if names != name || sources != source {
		t.Errorf("default branch %q named by %q, want %q by %q", names, sources, name, source)
	}
}

func TestGivenDefault_TheCodeHostsNameFollowsARename(t *testing.T) {
	r := newGivenRig(t)
	r.mustAdd(t, map[string]any{"default_branch": "develop", "default_branch_source": "code_host"})
	r.wantDefault(t, "develop", "provider")
	r.hostNames(t, "trunk")
	r.wantDefault(t, "trunk", "provider")
	if n := r.history(t); n != 2 {
		t.Errorf("%d entries in the repository's history, want one for each move", n)
	}
}

func TestGivenDefault_NoNameSetsNone(t *testing.T) {
	r := newGivenRig(t)
	r.mustAdd(t, nil)
	r.wantDefault(t, "", "")
	if n := r.count(`SELECT count(*) FROM repository_branches WHERE repository_id = $1`, r.repo.String()); n != 0 {
		t.Errorf("%d branches stored, want none", n)
	}
}

// Adding a repository that exists is no edit of what a person chose.
func TestGivenDefault_AddingAgainKeepsAPersonsChoice(t *testing.T) {
	for _, source := range []string{"", "code_host"} {
		t.Run("source="+source, func(t *testing.T) {
			r := newGivenRig(t)
			r.mustAdd(t, map[string]any{"default_branch": "develop"})
			again := map[string]any{"default_branch": "main"}
			if source != "" {
				again["default_branch_source"] = source
			}
			out := r.mustAdd(t, again)
			r.wantDefault(t, "develop", "admin")
			if shownDefault(out) != "develop" {
				t.Errorf("the answer names %q, the default is develop", shownDefault(out))
			}
		})
	}
}

func TestGivenDefault_Update(t *testing.T) {
	r := newGivenRig(t)
	r.mustAdd(t, nil)
	put := func(body map[string]any) map[string]any {
		t.Helper()
		code, out := r.call(t, r.tenant, r.assets.UpdateRepository, http.MethodPut, r.repo.String(), body)
		if code != http.StatusOK {
			t.Fatalf("update: %d %v", code, out)
		}
		return out
	}
	put(map[string]any{"default_branch": "develop", "default_branch_source": "code_host"})
	r.wantDefault(t, "develop", "provider")
	put(map[string]any{"default_branch": "main"})
	r.wantDefault(t, "main", "admin")
	if out := put(map[string]any{"default_branch": "develop", "default_branch_source": "code_host"}); shownDefault(out) != "main" {
		t.Errorf("the answer names %q, the default is main", shownDefault(out))
	}
	r.wantDefault(t, "main", "admin")
	put(map[string]any{"language": "Go"})
	r.wantDefault(t, "main", "admin")
	if out := put(map[string]any{"default_branch": ""}); shownDefault(out) != "main" {
		t.Errorf("an empty name is no change, the answer names %q", shownDefault(out))
	}
	r.wantDefault(t, "main", "admin")
}

// What the code host names is kept beside a person's choice, so the page can
// ask; a person's own name says nothing about the code host.
func TestGivenDefault_KeepsWhatTheCodeHostNames(t *testing.T) {
	r := newGivenRig(t)
	want := func(when, name string) {
		t.Helper()
		var got string
		if err := r.db.QueryRowContext(context.Background(), `SELECT COALESCE(host_default_branch, '') FROM asset_repositories WHERE asset_id = $1`, r.repo.String()).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != name {
			t.Errorf("%s: the code host's default branch is %q, want %q", when, got, name)
		}
	}
	r.mustAdd(t, map[string]any{"default_branch": "main"})
	want("a person's choice", "")
	for _, name := range []string{"trunk", "next"} {
		if code, out := r.call(t, r.tenant, r.assets.UpdateRepository, http.MethodPut, r.repo.String(),
			map[string]any{"default_branch": name, "default_branch_source": "code_host"}); code != http.StatusOK {
			t.Fatalf("update: %d %v", code, out)
		}
		want("a sync", name)
	}
	r.mustAdd(t, map[string]any{"default_branch": "trunk", "default_branch_source": "code_host"})
	want("added again", "trunk")
	r.wantDefault(t, "main", "admin")
}

// gone is a store whose caller leaves while the default branch is set.
type gone struct {
	branch.Repository
	leave func()
}

func (g gone) GetDefaultBranch(ctx context.Context, _ shared.ID) (*branch.Branch, error) {
	g.leave()
	return nil, ctx.Err()
}

// A request that ends halfway leaves no repository behind.
func TestGivenDefault_CancelledAddLeavesNothing(t *testing.T) {
	r := newGivenRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.svc.SetBranchRepository(gone{r.store, cancel})
	if _, _, err := r.svc.CreateRepositoryAsset(ctx, assetapp.CreateRepositoryAssetInput{TenantID: r.tenant.String(),
		Name: "shop", FullName: "acme/shop", Criticality: "medium", DefaultBranch: "main"}); err == nil {
		t.Fatal("the add went through, want an error")
	}
	if n := r.count(`SELECT count(*) FROM assets WHERE tenant_id = $1 AND deleted_at IS NULL`, r.tenant.String()); n != 0 {
		t.Errorf("%d repositories left behind, want none", n)
	}
}

// The field makes a name weaker, never stronger; anything else is refused and
// nothing is written.
func TestGivenDefault_UnknownSourceIsRefused(t *testing.T) {
	r := newGivenRig(t)
	for _, source := range []string{"admin", "person", "provider", "x", "CODE_HOST"} {
		if code, out := r.add(t, map[string]any{"default_branch": "develop", "default_branch_source": source}); code < 400 || code >= 500 {
			t.Errorf("source %q: %d %v, want a refusal", source, code, out)
		}
	}
	if n := r.count(`SELECT count(*) FROM assets WHERE tenant_id = $1`, r.tenant.String()); n != 0 {
		t.Errorf("%d repositories stored by refused requests", n)
	}
}

func TestGivenDefault_NotABranchName(t *testing.T) {
	r := newGivenRig(t)
	for _, name := range []string{"a b", "dev\nelop", "dev\u202eelop"} {
		if code, out := r.add(t, map[string]any{"default_branch": name}); code != http.StatusBadRequest {
			t.Errorf("name %q: %d %v, want 400", name, code, out)
		}
	}
}

func TestGivenDefault_AnotherOrganizationsRepository(t *testing.T) {
	r := newGivenRig(t)
	r.mustAdd(t, map[string]any{"default_branch": "develop"})
	if code, _ := r.call(t, r.other, r.assets.UpdateRepository, http.MethodPut, r.repo.String(), map[string]any{"default_branch": "main"}); code != http.StatusNotFound {
		t.Errorf("another organization's update: %d, want 404", code)
	}
	r.wantDefault(t, "develop", "admin")
}

func TestGivenDefault_TwoAtOnceLeaveOneDefault(t *testing.T) {
	r := newGivenRig(t)
	r.mustAdd(t, nil)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			r.call(t, r.tenant, r.assets.UpdateRepository, http.MethodPut, r.repo.String(), map[string]any{"default_branch": []string{"main", "develop"}[i%2]})
		})
	}
	wg.Wait()
	if n := r.count(`SELECT count(*) FROM repository_branches WHERE repository_id = $1 AND is_default`, r.repo.String()); n != 1 {
		t.Errorf("%d default branches, want one", n)
	}
}
