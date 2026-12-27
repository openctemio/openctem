package integration

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// hostService is the integration service that takes GitHub's events.
func (r *defaultRig) hostService() *integrationapp.IntegrationService {
	svc := integrationapp.NewIntegrationService(nil, nil, nil, logger.NewNop())
	svc.SetRepoImportRepos(postgres.NewAssetRepository(r.db), postgres.NewRepositoryExtensionRepository(r.db), postgres.NewBranchRepository(r.db))
	svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(r.db), nil)
	return svc
}

// hostSays delivers a verified GitHub event that names the default branch.
func (r *defaultRig) hostSays(t *testing.T, svc *integrationapp.IntegrationService, tenant shared.ID, def string) {
	t.Helper()
	ev, err := integrationapp.ParseGitHubPush([]byte(`{"action":"edited","repository":{"full_name":"acme/api","default_branch":"` + def + `"}}`))
	if err != nil {
		t.Fatal(err)
	}
	ev.Host = "github.com"
	if _, err := svc.HandleGitHubPush(context.Background(), tenant, ev); err != nil {
		t.Fatal(err)
	}
}

func (r *defaultRig) branchOnly(t *testing.T, rule string) (only bool) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT branch_only FROM findings WHERE tenant_id = $1 AND rule_id = $2`, r.tenant.String(), rule).Scan(&only); err != nil {
		t.Fatal(err)
	}
	return only
}

// The default branch is renamed at the code host. While nobody tells the
// platform, a finding that returns on the new branch stays closed and a new
// one is left out of the lists. Once the code host names the new default,
// the mark moves in one write and the next run repairs both.
func TestDefaultBranchRenamedAtTheCodeHost(t *testing.T) {
	k, x, fresh := odFinding("go.k", 1), odFinding("go.back", 2), odFinding("go.fresh", 3)
	r := newDefaultRig(t, "main", "main", k, x)
	r.push(t, "main", k)
	if s := r.status(t, "go.back"); s != "resolved" {
		t.Fatalf("setup: fixed on main, status %s", s)
	}
	r.push(t, "trunk", k, x, fresh)
	if s := r.status(t, "go.back"); s != "resolved" || !r.branchOnly(t, "go.fresh") {
		t.Fatalf("setup: the damage is not there: status %s, branch only %v", s, r.branchOnly(t, "go.fresh"))
	}

	svc := r.hostService()
	r.hostSays(t, svc, shared.NewID(), "trunk") // another organization's event
	if d := r.defaults(t); d != "main" {
		t.Fatalf("another organization's event moved the default to %q", d)
	}
	r.hostSays(t, svc, r.tenant, "trunk")
	r.hostSays(t, svc, r.tenant, "trunk")
	if d, h := r.defaults(t), r.history(t); d != "trunk" || h != 1 {
		t.Fatalf("default %q, %d history entries, want trunk and 1", d, h)
	}

	id, _, _ := r.push(t, "trunk", k, x, fresh)
	run, err := r.svc.GetRun(context.Background(), r.tenant, shared.MustIDFromString(id))
	if err != nil || run.DefaultBranch != "trunk" || !run.IsDefaultBranch {
		t.Fatalf("run against %q (%v)", run.DefaultBranch, err)
	}
	if s := r.status(t, "go.back"); s == "resolved" {
		t.Error("the returned finding stays closed after the rename is known")
	}
	if r.branchOnly(t, "go.fresh") {
		t.Error("a finding of the new default branch is still left out of the lists")
	}
	// The old branch keeps its row and what was found on it.
	repo := postgres.NewBranchRepository(r.db)
	for name, want := range map[string][]string{"main": {"go.k"}, "trunk": {"go.back", "go.fresh", "go.k"}} {
		if _, err := repo.GetByName(context.Background(), r.repo, name); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := r.openOn(t, name); !slices.Equal(got, want) {
			t.Errorf("open on %s = %v, want %v", name, got, want)
		}
	}
}

// openOn lists the rules of the findings open on a branch.
func (r *defaultRig) openOn(t *testing.T, name string) (rules []string) {
	t.Helper()
	rows, err := r.db.QueryContext(t.Context(), `SELECT f.rule_id FROM finding_branch_occurrences o
		JOIN findings f ON f.id = o.finding_id JOIN repository_branches b ON b.id = o.branch_id
		WHERE o.tenant_id = $1 AND b.repository_id = $2 AND b.name = $3 AND o.status = 'open' ORDER BY 1`,
		r.tenant.String(), r.repo.String(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		rules = append(rules, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return rules
}

// What the code host reports never replaces a default a person chose.
func TestDefaultBranchRenamedKeepsAPersonsChoice(t *testing.T) {
	r := newDefaultRig(t, "main", "", odFinding("go.k", 1))
	repo := postgres.NewBranchRepository(r.db)
	b, err := repo.GetByName(context.Background(), r.repo, "main")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SetDefaultBranch(context.Background(), r.repo, b.ID(), branch.DefaultSourceAdmin); err != nil {
		t.Fatal(err)
	}
	before := r.history(t)
	r.hostSays(t, r.hostService(), r.tenant, "trunk")
	if d, h := r.defaults(t), r.history(t); d != "main" || h != before {
		t.Fatalf("default %q, %d new history entries, want the person's main and none", d, h-before)
	}
}

// A request for a full code scan adds no second default branch, so a finding
// that comes back on the real one opens again and counts as known.
func TestFullScanRequestAddsNoSecondDefault(t *testing.T) {
	k, x := odFinding("go.k", 1), odFinding("go.back", 2)
	r := newDefaultRig(t, "develop", "develop", k, x)
	r.push(t, "develop", k)
	if err := postgres.NewCodeScanRepository(r.db).EnsureDefaultBranch(context.Background(), r.tenant, r.repo, "main"); err != nil {
		t.Fatal(err)
	}
	if d := r.defaults(t); d != "develop" {
		t.Fatalf("default branches %q", d)
	}
	r.push(t, "develop", k, x)
	if s := r.status(t, "go.back"); s == "resolved" {
		t.Error("the returned finding stays closed")
	}
	if _, _, v := r.push(t, "develop", k, x); newCount(v) != 0 {
		t.Errorf("%v findings count as new on the default branch", newCount(v))
	}
}

// A default branch added by hand replaces the one there was. The person's
// choice stands, and the verdict says that the branch was never scanned.
func TestDefaultBranchAddedByHandReplaces(t *testing.T) {
	r := newDefaultRig(t, "main", "main", odFinding("go.k", 1))
	repo := postgres.NewBranchRepository(r.db)
	svc := assetapp.NewBranchService(repo, logger.NewNop())
	if _, err := svc.CreateBranch(context.Background(), assetapp.CreateBranchInput{RepositoryID: r.repo.String(), Name: "aaa", BranchType: "main", IsDefault: true}); err != nil {
		t.Fatal(err)
	}
	if d := r.defaults(t); d != "aaa" {
		t.Fatalf("default branches %q, want the one added by hand", d)
	}
	_, _, v := r.push(t, "main", odFinding("go.k", 1))
	if text := fmt.Sprint(v["reasons"]); !strings.Contains(text, "aaa") || !strings.Contains(text, "never scanned") || !strings.Contains(text, "main was scanned on") {
		t.Fatalf("the verdict does not say it: %s", text)
	}
}
