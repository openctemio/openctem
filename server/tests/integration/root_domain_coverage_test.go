package integration

// A root domain (asset type `domain`) gets the port scan and the web probe
// in continuous coverage like a name under it does, and every gate judges
// it exactly as it judges a subdomain: an exclusion, a rejection, an
// undecided asset, the platform guardrails and the low-impact limits of an
// unclassified asset.

import (
	"context"
	"slices"
	"testing"

	coverageapp "github.com/openctemio/openctem/server/internal/app/coverage"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestRootDomainCoverage_PortScanAndProbe(t *testing.T) {
	g := newCovRig(t)
	ctx := context.Background()
	a := g.r.newTenant()
	g.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern) VALUES ($1, 'domain', 'root.test'), ($1, 'domain', 'noaddr.test')`, a.tenant)
	apex := g.asset(a, "root.test", "domain", "", "")
	bare := g.asset(a, "noaddr.test", "domain", "", "")
	ip := g.asset(a, "203.0.113.60", "ip_address", "", "")
	g.rel(a, apex, ip, "resolves_to")

	f := &fakeStarter{t: t, calls: map[string][]string{}, runs: map[string]shared.ID{}, busy: map[string]bool{}}
	f.execRun = func(id shared.ID) {
		g.exec(`INSERT INTO scan_runs (id, tenant_id, trigger_type, status, kind) VALUES ($1, $2, 'manual', 'running', 'system')`, id, a.tenant)
	}
	g.svc.EnablePlanning(g.repo, f, coverageapp.GovernanceSwitch{Modes: &fixedMode{m: scangov.ModeOff}}, coverageapp.Config{})
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}

	states, bareStates := g.states(a, apex), g.states(a, bare)
	for _, capability := range []string{"scan.ports", "probe.http"} {
		if !slices.Contains(f.calls[capability], "root.test") {
			t.Errorf("%s batch = %v, want the resolving root domain in it", capability, f.calls[capability])
		}
		if slices.Contains(f.calls[capability], "noaddr.test") {
			t.Errorf("%s batch = %v: a name with no address is not scanned", capability, f.calls[capability])
		}
		if states[capability] != "queued:" {
			t.Errorf("root %s = %q, want queued", capability, states[capability])
		}
		if bareStates[capability] != "not_applicable:resolves" {
			t.Errorf("root without address %s = %q", capability, bareStates[capability])
		}
	}
}

func TestRootDomainCoverage_SameGateAsSubdomain(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	if _, err := db.ExecContext(ctx, `UPDATE tenants SET scan_approval_policy = 'off' WHERE id = $1`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	// Each case has a root domain and a subdomain of another domain in the
	// same situation.
	type twin struct{ root, sub string }
	var (
		inScope  = twin{"in-root.example", "a.in-sub.example"}
		excluded = twin{"excl-root.example", "a.excl-sub.example"}
		rejected = twin{"rej-root.example", "a.rej-sub.example"}
		pending  = twin{"pend-root.example", "a.pend-sub.example"}
		unclass  = twin{"unc-root.example", "a.unc-sub.example"}
		foreign  = twin{"foreign-root.example", "a.foreign-sub.example"}
	)
	for _, tw := range []twin{inScope, excluded, rejected} {
		seedScopeTarget(t, db, tenant, "domain", tw.root)
		seedScopeTarget(t, db, tenant, "domain", tw.sub)
	}
	// An entry on another name makes the domain one of the organization's
	// own without covering the asset.
	for _, root := range []string{"pend-root.example", "pend-sub.example", "unc-root.example", "unc-sub.example"} {
		seedScopeTarget(t, db, tenant, "domain", "www."+root)
	}
	for _, tw := range []twin{inScope, excluded, rejected, pending, unclass, foreign} {
		root := seedOwnedAsset(t, db, tenant, tw.root, "domain")
		sub := seedOwnedAsset(t, db, tenant, tw.sub, "subdomain")
		switch tw {
		case rejected:
			decide(t, db, tenant, root, "rejected")
			decide(t, db, tenant, sub, "rejected")
		case pending:
			decide(t, db, tenant, root, "needs_review")
			decide(t, db, tenant, sub, "needs_review")
		}
	}
	seedApprovedExclusion(t, db, tenant, "domain", excluded.root)
	seedApprovedExclusion(t, db, tenant, "domain", excluded.sub)

	svc := newTriggerServiceWith(db, scansvc.WithScopeExclusionFilter(scopeService(db)),
		scansvc.WithAttributionGate(unclassifiedGate(db)))
	// The verdict on one name for a coverage job: "" allowed, "excluded", or
	// the refusal code. job is set where the claim check sets it, which is
	// where the low-impact limits apply.
	verdict := func(name, capability, tool string, job bool) string {
		t.Helper()
		in := scansvc.DispatchTargetsInput{TenantID: tenant, Targets: []string{name},
			SystemPolicy: "coverage", Path: "auto_coverage", Tool: tool, Capability: capability}
		if job {
			in.Job = &scopedom.JobShape{Tool: tool, Capability: capability}
		}
		got, err := svc.ResolveDispatchTargets(ctx, in)
		if err != nil {
			t.Fatalf("%s %s: %v", name, capability, err)
		}
		switch {
		case slices.Equal(got.Allowed, []string{name}):
			return ""
		case slices.Contains(got.Excluded, name):
			return "excluded"
		case len(got.Refused) == 1:
			return got.Refused[0].Code
		}
		t.Fatalf("%s %s: no verdict in %+v", name, capability, got)
		return ""
	}

	for _, c := range []struct {
		name  string
		names twin
		// Verdicts of the dispatch gate, then of the claim check for the
		// port scan and the web probe.
		start, claimPorts, claimProbe string
	}{
		// No address is recorded for these names and the claim's job names
		// no ports, so the port scan of a name stops at "web ports only".
		{"in scope", inScope, "", scopedom.RefusalWebPortsOnly, ""},
		{"excluded", excluded, "excluded", "excluded", "excluded"},
		{"rejected", rejected, scopedom.RefusalRejected, scopedom.RefusalRejected, scopedom.RefusalRejected},
		{"undecided", pending, scopedom.RefusalNeedsReview, scopedom.RefusalNeedsReview, scopedom.RefusalNeedsReview},
		// The job here sets no rate or port limits, so it is outside the
		// low-impact profile.
		{"unclassified", unclass, "", scopedom.RefusalLowImpact, scopedom.RefusalLowImpact},
		{"guardrailed", foreign, scopedom.RefusalGuardrailed, scopedom.RefusalGuardrailed, scopedom.RefusalGuardrailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, name := range []string{c.names.root, c.names.sub} {
				for _, p := range []struct{ capability, tool, claim string }{
					{"scan.ports", "naabu", c.claimPorts},
					{"probe.http", "httpx", c.claimProbe},
				} {
					if got := verdict(name, p.capability, p.tool, false); got != c.start {
						t.Errorf("%s %s at start: %q, want %q", name, p.capability, got, c.start)
					}
					if got := verdict(name, p.capability, p.tool, true); got != p.claim {
						t.Errorf("%s %s at claim: %q, want %q", name, p.capability, got, p.claim)
					}
				}
			}
		})
	}
}
