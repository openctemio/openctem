package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// job is one CI job of a project at path, with the ids its host gives it.
// ns is the project's direct namespace (its group or subgroup).
func (r *ciRig) job(t *testing.T, cfg *cirun.TrustConfig, tenant shared.ID, path, projectID, ns, nsID string) (int, string) {
	t.Helper()
	code, out := r.exchange(tenant, r.idp.token(t, cfg.Audience, path, "main", strings.Repeat("a", 40),
		map[string]any{"job_id": shared.NewID().String()[:12], "project_id": projectID, "namespace_path": ns, "namespace_id": nsID}))
	c, _ := out["code"].(string)
	return code, c
}

func (r *ciRig) admitted(t *testing.T, what string, cfg *cirun.TrustConfig, path, projectID, ns, nsID string) {
	t.Helper()
	if code, c := r.job(t, cfg, r.tenant, path, projectID, ns, nsID); code != http.StatusCreated {
		t.Fatalf("%s: %s refused: %d %s", what, path, code, c)
	}
}

func (r *ciRig) blocked(t *testing.T, what string, cfg *cirun.TrustConfig, path, projectID, ns, nsID string) {
	t.Helper()
	if code, c := r.job(t, cfg, r.tenant, path, projectID, ns, nsID); code != http.StatusUnauthorized || c != "CI_TOKEN_REPOSITORY_BLOCKED" {
		t.Fatalf("%s: %s not refused as blocked: %d %s", what, path, code, c)
	}
}

func project(name string) cirun.NewRepositoryItem {
	return cirun.NewRepositoryItem{Kind: cirun.NewRepoProject, Name: name}
}

func group(name string) cirun.NewRepositoryItem {
	return cirun.NewRepositoryItem{Kind: cirun.NewRepoGroup, Name: name}
}

func (r *ciRig) mustDecide(t *testing.T, cfg *cirun.TrustConfig, action string, items ...cirun.NewRepositoryItem) {
	t.Helper()
	if err := r.decide(r.tenant, cfg.ID, action, items...); err != nil {
		t.Fatalf("%s %v: %v", action, items, err)
	}
}

func eachMode(t *testing.T, f func(t *testing.T, hold bool)) {
	t.Run("accept", func(t *testing.T) { f(t, false) })
	t.Run("hold", func(t *testing.T) { f(t, true) })
}

// openTrust accepts new projects on any branch.
func (r *ciRig) openTrust(t *testing.T, tenant shared.ID) *cirun.TrustConfig {
	t.Helper()
	r.svc.SetNewRepositoryStore(r.repo)
	c, err := r.svc.CreateTrustConfig(context.Background(), tenant, cirunapp.TrustConfigInput{Name: "every-" + shared.NewID().String()[28:],
		Provider: "gitlab", Issuer: r.idp.url, Rules: cirun.Rules{AllRepositories: true}}, cirunapp.Actor{Email: "admin@acme.test"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// setHold switches the trust to holding new projects.
func (r *ciRig) setHold(t *testing.T, cfg *cirun.TrustConfig) {
	t.Helper()
	cur, err := r.repo.GetTrustConfig(context.Background(), r.tenant, cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	cur.Rules.NewRepositories = cirun.NewRepositoriesHold
	if err := r.repo.UpdateTrustConfig(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
}

// A block names a project, not a path: renamed or moved to another group,
// the project stays blocked, whether new projects are accepted or held.
func TestCIBlock_ProjectFollowsItsID(t *testing.T) {
	eachMode(t, func(t *testing.T, hold bool) {
		r := newCIRig(t)
		cfg := r.openTrust(t, r.tenant)
		r.admitted(t, "first run", cfg, "shop/demo", "42", "shop", "500")
		r.mustDecide(t, cfg, cirun.DecisionBlock, project("shop/demo"))
		if hold {
			r.setHold(t, cfg)
		}
		r.blocked(t, "same path", cfg, "shop/demo", "42", "shop", "500")
		r.blocked(t, "renamed", cfg, "shop/demo-2", "42", "shop", "500")
		r.blocked(t, "moved to another group", cfg, "billing/demo", "42", "billing", "600")
		if !hold {
			r.admitted(t, "another project of the group", cfg, "shop/web", "43", "shop", "500")
		}
		// Unblocking the row lifts it under every path.
		r.mustDecide(t, cfg, cirun.DecisionUnblock, project("shop/demo"))
		if !hold {
			r.admitted(t, "unblocked", cfg, "billing/demo", "42", "billing", "600")
		}
	})
}

// A path blocked before any run has no id: the first refused run under the
// path gives the block its id.
func TestCIBlock_LearnsTheIDFromARefusedRun(t *testing.T) {
	r := newCIRig(t)
	cfg := r.openTrust(t, r.tenant)
	r.mustDecide(t, cfg, cirun.DecisionBlock, project("shop/demo"))
	r.blocked(t, "first run", cfg, "shop/demo", "42", "shop", "500")
	r.blocked(t, "renamed", cfg, "shop/other", "42", "shop", "500")
	// The id is the first one seen: another project under the path is
	// refused for its path and never replaces it.
	r.blocked(t, "another project at the path", cfg, "shop/demo", "99", "shop", "500")
	r.blocked(t, "still the first project", cfg, "shop/third", "42", "shop", "500")
	r.admitted(t, "the other project under a path of its own", cfg, "shop/fresh", "99", "shop", "500")
}

// A different project that takes a blocked path is blocked too: deleting and
// creating the project again gives it a new id, so letting it in would make
// that a way round the block. Unblock lifts it.
func TestCIBlock_PathStaysBlockedForAnotherProject(t *testing.T) {
	r := newCIRig(t)
	cfg := r.openTrust(t, r.tenant)
	r.mustDecide(t, cfg, cirun.DecisionBlock, project("shop/demo"))
	r.blocked(t, "the blocked project", cfg, "shop/demo", "42", "shop", "500")
	r.blocked(t, "created again", cfg, "shop/demo", "99", "shop", "500")
	r.mustDecide(t, cfg, cirun.DecisionUnblock, project("shop/demo"))
	r.admitted(t, "unblocked", cfg, "shop/demo", "99", "shop", "500")
}

// A blocked group stays blocked when it is renamed or moved below another
// group, for its known subgroups and, once a direct project ran under the
// new name, for projects and subgroups never seen before.
func TestCIBlock_GroupFollowsItsNamespace(t *testing.T) {
	eachMode(t, func(t *testing.T, hold bool) {
		r := newCIRig(t)
		cfg := r.openTrust(t, r.tenant)
		r.admitted(t, "first run", cfg, "shop/web", "1", "shop", "500")
		r.admitted(t, "subgroup", cfg, "shop/mobile/ios", "2", "shop/mobile", "501")
		r.mustDecide(t, cfg, cirun.DecisionBlock, group("shop"))
		if hold {
			r.setHold(t, cfg)
		}
		r.blocked(t, "same name", cfg, "shop/web", "1", "shop", "500")
		r.blocked(t, "renamed, known project", cfg, "store/web", "1", "store", "500")
		r.blocked(t, "renamed, new project", cfg, "store/new", "3", "store", "500")
		r.blocked(t, "renamed, known subgroup, new project", cfg, "store/mobile/android", "4", "store/mobile", "501")
		r.blocked(t, "renamed, new subgroup", cfg, "store/desktop/app", "5", "store/desktop", "502")
		r.blocked(t, "moved below another group", cfg, "retail/shop/new", "6", "retail/shop", "500")
		if !hold {
			r.admitted(t, "the other group", cfg, "retail/other", "7", "retail", "700")
		}
		r.mustDecide(t, cfg, cirun.DecisionUnblock, group("shop"))
		if !hold {
			r.admitted(t, "unblocked", cfg, "store/new", "3", "store", "500")
		}
	})
}

// A project seen in a blocked group stays blocked when it is moved out of
// the group. An administrator who lists the project by its new path lets it
// in; the group stays blocked.
func TestCIBlock_ProjectMovedOutOfABlockedGroup(t *testing.T) {
	r := newCIRig(t)
	cfg := r.openTrust(t, r.tenant)
	r.admitted(t, "first run", cfg, "shop/web", "1", "shop", "500")
	r.mustDecide(t, cfg, cirun.DecisionBlock, group("shop"))
	r.blocked(t, "moved out", cfg, "billing/web", "1", "billing", "600")
	r.blocked(t, "first seen while blocked", cfg, "shop/late", "8", "shop", "500")
	r.blocked(t, "then moved out", cfg, "billing/late", "8", "billing", "600")
	r.admitted(t, "a project of the other group", cfg, "billing/api", "9", "billing", "600")
	r.mustDecide(t, cfg, cirun.DecisionApprove, project("billing/web"))
	r.admitted(t, "listed by an administrator", cfg, "billing/web", "1", "billing", "600")
	r.blocked(t, "the group", cfg, "shop/new", "10", "shop", "500")
}

// A blocked project leaves scope under every path it was accepted with, and
// a blocked group's renamed projects leave with it.
func TestCIBlock_LeavesScopeUnderEveryPath(t *testing.T) {
	r := newCIScopeRig(t)
	r.svc.SetNewRepositoryStore(r.repo)
	cfg := r.scopeTrust(r.tenant, cirun.Rules{AllRepositories: true})
	inScope := func(what, path string, want bool) {
		t.Helper()
		if got := r.entry(r.tenant, r.host+"/"+path) != nil; got != want {
			t.Fatalf("%s: %s in scope %v, want %v", what, path, got, want)
		}
	}
	decide := func(item cirun.NewRepositoryItem) {
		t.Helper()
		if _, err := r.svc.DecideNewRepositories(context.Background(), r.tenant, cfg.ID,
			cirun.NewRepositoryDecision{Action: cirun.DecisionBlock, Items: []cirun.NewRepositoryItem{item}}, r.admin); err != nil {
			t.Fatal(err)
		}
	}
	r.admitted(t, "first run", cfg, "shop/demo", "42", "shop", "500")
	r.admitted(t, "after a rename", cfg, "shop/demo-2", "42", "shop", "500")
	r.admitted(t, "another project", cfg, "shop/web", "43", "shop", "500")
	r.admitted(t, "a group", cfg, "tools/x", "50", "tools", "900")
	r.admitted(t, "the group after a rename", cfg, "kit/x", "50", "kit", "900")
	decide(project("shop/demo-2"))
	inScope("current path", "shop/demo-2", false)
	inScope("earlier path", "shop/demo", false)
	inScope("another project", "shop/web", true)
	decide(group("kit"))
	inScope("group", "kit/x", false)
	inScope("group's earlier name", "tools/x", false)
	inScope("another group", "shop/web", true)
}
