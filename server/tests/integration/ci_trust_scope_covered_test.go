package integration

// A CI trust whose patterns overlap ("team/**" and "team/sub/app") keeps one
// scope entry for the wider pattern; the narrower one is covered
// (docs/rfcs/RFC-054-scope-model.md, "Repository entries and CI trusts").

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"testing"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// updateRules changes the trust's repository rules as the administrator.
func (r *ciScopeRig) updateRules(tenantID shared.ID, cfg *cirun.TrustConfig, rules cirun.Rules) {
	r.t.Helper()
	in := cirunapp.TrustConfigInput{Name: cfg.Name, Provider: "gitlab", Issuer: cfg.Issuer, Audience: cfg.Audience, Rules: rules}
	if _, err := r.svc.UpdateTrustConfig(context.Background(), tenantID, cfg.ID, in, r.admin); err != nil {
		r.t.Fatalf("update trust: %v", err)
	}
}

// scopeIn is the trust's wanted scope as the administrator saves it.
func (r *ciScopeRig) scopeIn(cfg *cirun.TrustConfig, patterns ...string) scopeapp.CITrustScope {
	return scopeapp.CITrustScope{TrustID: cfg.ID, TrustName: cfg.Name, Patterns: patterns, By: r.admin.UserID,
		Actor: scopeapp.Actor{UserID: r.admin.UserID, CanApprove: true}, MayCreate: true}
}

// actions is "pattern=action[>covered_by]" per outcome, sorted.
func actions(out []scopedom.CITrustSyncOutcome) string {
	s := make([]string, 0, len(out))
	for _, o := range out {
		a := o.Pattern + "=" + o.Action
		if o.CoveredBy != "" {
			a += ">" + o.CoveredBy
		}
		s = append(s, a)
	}
	sort.Strings(s)
	return strings.Join(s, " ")
}

// want is the expected actions, in the order actions prints them.
func want(items ...string) string {
	sort.Strings(items)
	return strings.Join(items, " ")
}

// planThenSync runs the dry run and the sync for the same wanted scope and
// requires the same answer.
func (r *ciScopeRig) planThenSync(tenantID shared.ID, in scopeapp.CITrustScope) string {
	r.t.Helper()
	ctx := context.Background()
	plan, err := r.scope.PlanCITrust(ctx, tenantID, in)
	if err != nil {
		r.t.Fatalf("plan: %v", err)
	}
	got, err := r.scope.SyncCITrust(ctx, tenantID, in)
	if err != nil {
		r.t.Fatalf("sync: %v", err)
	}
	if actions(plan) != actions(got) {
		r.t.Fatalf("plan %q != sync %q", actions(plan), actions(got))
	}
	return actions(got)
}

// Wide and narrow patterns in one trust: one entry, the narrow pattern is
// covered, the dry run agrees, and another tenant's equal entry is not
// touched.
func TestCITrustScope_CoveredPatternSameSync(t *testing.T) {
	r := newCIScopeRig(t)
	ctx := context.Background()
	wide, narrow := r.host+"/team/*", r.host+"/team/sub/app"
	other, err := r.scope.CreateTarget(ctx, scopeapp.CreateTargetInput{TenantID: r.other.String(), TargetType: "repository", Pattern: narrow})
	if err != nil {
		t.Fatal(err)
	}

	cfg := r.scopeTrust(r.tenant, cirun.Rules{Owners: []string{"seed"}})
	got := r.planThenSync(r.tenant, r.scopeIn(cfg, narrow, wide))
	if w := want(narrow+"=covered>"+wide, r.host+"/seed/*=retired", wide+"=created"); got != w {
		t.Fatalf("outcomes %q, want %q", got, w)
	}
	if e := r.entry(r.tenant, wide); e == nil || e.Status() != scopedom.StatusActive {
		t.Fatalf("wide entry: %+v", e)
	}
	if r.entry(r.tenant, narrow) != nil {
		t.Fatal("a covered pattern got its own entry")
	}
	if links := r.links(r.tenant, cfg.ID); len(links) != 1 || links[0].Pattern != wide {
		t.Fatalf("links: %+v", links)
	}
	// Again: nothing changes.
	if got := r.planThenSync(r.tenant, r.scopeIn(cfg, narrow, wide)); got != want(narrow+"=covered>"+wide, wide+"=kept") {
		t.Fatalf("second sync: %q", got)
	}
	// Tenant B's own entry for the same repository is untouched.
	if e := r.entry(r.other, narrow); e == nil || !e.ID().Equals(other.ID()) {
		t.Fatalf("the other tenant's entry: %+v", e)
	}

	// A verified pipeline of the narrow repository is recorded on the wide
	// pattern that covers it.
	cfg = r.trustWithRules(t, cfg, cirun.Rules{Repositories: []string{"team/**", "team/sub/app"}})
	code, ex := r.exchange(r.tenant, r.idp.token(t, cfg.Audience, "team/sub/app", "main", strings.Repeat("c", 40), nil))
	if code != http.StatusCreated {
		t.Fatalf("exchange: %d %v", code, ex)
	}
	links := r.links(r.tenant, cfg.ID)
	if len(links) != 1 || links[0].Pattern != wide || links[0].SeenAt == nil || links[0].SeenRepository != narrow {
		t.Fatalf("evidence: %+v", links)
	}
	if r.entry(r.tenant, narrow) != nil {
		t.Fatal("a run created the covered entry")
	}
}

// trustWithRules saves the rules and answers the trust as stored.
func (r *ciScopeRig) trustWithRules(t *testing.T, cfg *cirun.TrustConfig, rules cirun.Rules) *cirun.TrustConfig {
	t.Helper()
	r.updateRules(r.tenant, cfg, rules)
	c, err := r.svc.GetTrustConfig(context.Background(), r.tenant, cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The narrow pattern came first and has its own entry. Adding the wide one
// keeps it (the wide entry is new) until a later sync, here the next
// verified run, retires it; scope never goes without the repository.
// Dropping the wide pattern later brings the narrow entry back first.
func TestCITrustScope_CoveredPatternLaterSyncAndWideRemoved(t *testing.T) {
	r := newCIScopeRig(t)
	ctx := context.Background()
	wide, narrow := r.host+"/team/*", r.host+"/team/sub/app"
	cfg := r.scopeTrust(r.tenant, cirun.Rules{Repositories: []string{"team/sub/app"}})
	first := r.entry(r.tenant, narrow)
	if first == nil || first.Origin() != scopedom.OriginCITrust {
		t.Fatalf("narrow entry: %+v", first)
	}

	// Wide added: created; the narrow entry stays while the wide one is new.
	cfg = r.trustWithRules(t, cfg, cirun.Rules{Repositories: []string{"team/**", "team/sub/app"}})
	if r.entry(r.tenant, wide) == nil || r.entry(r.tenant, narrow) == nil {
		t.Fatal("the narrow entry went before the wide one was in effect")
	}

	// The dry run and the next sync agree: the narrow entry is redundant.
	plan, err := r.scope.PlanCITrust(ctx, r.tenant, r.scopeIn(cfg, cirun.ScopePatterns(cfg)...))
	if err != nil {
		t.Fatal(err)
	}
	if got := actions(plan); got != want(narrow+"=covered>"+wide, wide+"=kept") {
		t.Fatalf("plan: %q", got)
	}
	// A verified run syncs the trust when a covered pattern still holds an
	// entry, then records the evidence on the wide pattern.
	if code, ex := r.exchange(r.tenant, r.idp.token(t, cfg.Audience, "team/sub/app", "main", strings.Repeat("d", 40), nil)); code != http.StatusCreated {
		t.Fatalf("exchange: %d %v", code, ex)
	}
	if r.entry(r.tenant, narrow) != nil {
		t.Fatal("the redundant narrow entry was not retired")
	}
	links := r.links(r.tenant, cfg.ID)
	if len(links) != 1 || links[0].Pattern != wide || links[0].SeenAt == nil {
		t.Fatalf("links: %+v", links)
	}

	// Wide removed: the narrow entry is created again, the wide one retires.
	r.updateRules(r.tenant, cfg, cirun.Rules{Repositories: []string{"team/sub/app"}})
	if e := r.entry(r.tenant, narrow); e == nil || e.Status() != scopedom.StatusActive || e.ID().Equals(first.ID()) {
		t.Fatalf("narrow entry after the wide one left: %+v", e)
	}
	if r.entry(r.tenant, wide) != nil {
		t.Fatal("the dropped wide entry stayed")
	}
}

// An entry a person made for the narrow repository is linked and kept as
// before, never retired by the trust, and stays after the trust.
func TestCITrustScope_CoveredPatternPersonEntryUntouched(t *testing.T) {
	r := newCIScopeRig(t)
	ctx := context.Background()
	wide, narrow := r.host+"/beta/*", r.host+"/beta/app"
	manual, err := r.scope.CreateTarget(ctx, scopeapp.CreateTargetInput{TenantID: r.tenant.String(), TargetType: "repository", Pattern: narrow})
	if err != nil {
		t.Fatal(err)
	}
	cfg := r.scopeTrust(r.tenant, cirun.Rules{Repositories: []string{"beta/**", "beta/app"}})
	for i := 0; i < 2; i++ {
		got := r.planThenSync(r.tenant, r.scopeIn(cfg, cirun.ScopePatterns(cfg)...))
		if got != want(narrow+"=kept", wide+"=kept") {
			t.Fatalf("sync %d: %q", i, got)
		}
	}
	if e := r.entry(r.tenant, narrow); e == nil || !e.ID().Equals(manual.ID()) || e.Origin() == scopedom.OriginCITrust {
		t.Fatalf("the person's entry: %+v", e)
	}
	if err := r.svc.DeleteTrustConfig(ctx, r.tenant, cfg.ID, cirunapp.Actor{}); err != nil {
		t.Fatal(err)
	}
	if r.entry(r.tenant, narrow) == nil || r.entry(r.tenant, wide) != nil {
		t.Fatal("after the trust: the person's entry must stay and the trust's go")
	}
}
