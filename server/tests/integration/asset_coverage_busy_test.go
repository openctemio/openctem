package integration

import (
	"context"
	"sort"
	"strings"
	"testing"

	coverageapp "github.com/openctemio/openctem/server/internal/app/coverage"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A batch offered while the capability's run is active keeps its refusals:
// the refused pairs are blocked and not offered again, the others stay due,
// and another organization's assets of the same names are untouched.
func TestAssetCoverage_BusyKeepsRefusals(t *testing.T) {
	g := newCovRig(t)
	ctx := context.Background()
	a, b := g.r.newTenant(), g.r.newTenant()

	names := []string{"a.busy.test", "b.busy.test", "c.busy.test", "d.busy.test", "e.busy.test"}
	ids, other := map[string]shared.ID{}, map[string]shared.ID{}
	for _, tn := range []v2Tenant{a, b} {
		g.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern) VALUES ($1, 'domain', '*.busy.test')`, tn.tenant)
	}
	for _, n := range names {
		ids[n] = g.asset(a, n, "subdomain", "", "")
		other[n] = g.asset(b, n, "subdomain", "", "")
	}
	f := &fakeStarter{t: t, calls: map[string][]string{}, runs: map[string]shared.ID{}, asked: map[string][]string{},
		busy: map[string]bool{"resolve.dns": true}}
	f.execRun = func(shared.ID) {}
	g.svc.EnablePlanning(g.repo, f, coverageapp.GovernanceSwitch{Modes: fixedMode{m: scangov.ModeOff}}, coverageapp.Config{})
	// The other organization's pairs exist and are due.
	if _, err := g.svc.RunTenant(ctx, b.tenant); err != nil {
		t.Fatal(err)
	}

	f.refuse = map[string]string{"b.busy.test": "shared_network", "d.busy.test": "shared_network"}
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		want := "due:"
		if f.refuse[n] != "" {
			want = "blocked:shared_network"
		}
		if got := g.states(a, ids[n])["resolve.dns"]; got != want {
			t.Errorf("%s resolve.dns = %q, want %q", n, got, want)
		}
		if got := g.states(b, other[n])["resolve.dns"]; got != "due:" {
			t.Errorf("other organization %s resolve.dns = %q, want due", n, got)
		}
	}
	var unrechecked int
	if err := g.r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM asset_coverage WHERE tenant_id = $1 AND capability = 'resolve.dns'
		AND state = 'blocked' AND (next_due_at IS NULL OR next_due_at <= now())`, a.tenant.String()).Scan(&unrechecked); err != nil {
		t.Fatal(err)
	}
	if unrechecked != 0 {
		t.Errorf("%d blocked pairs have no later recheck time", unrechecked)
	}

	// The next pass does not ask about the refused names again.
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	asked := append([]string(nil), f.asked["resolve.dns"]...)
	sort.Strings(asked)
	if got := strings.Join(asked, ","); got != "a.busy.test,c.busy.test,e.busy.test" {
		t.Errorf("next pass asked about %q", got)
	}
}
