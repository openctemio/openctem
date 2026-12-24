package scanrun

import (
	"context"
	"slices"
	"testing"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// siteExclusions is the real scope service over fixed URL exclusions.
type siteExclusions struct{ scopedom.ExclusionRepository }

func (siteExclusions) ListActive(_ context.Context, tenantID shared.ID) ([]*scopedom.Exclusion, error) {
	e, err := scopedom.NewExclusion(tenantID, scopedom.ExclusionTypeURL, "https://app.acme.com/*", "test", nil, "requester")
	if err == nil {
		err = e.Approve("approver")
	}
	return []*scopedom.Exclusion{e}, err
}

// The HTTP probe after a port scan gets the other ports of a host whose https
// site is excluded; the plan records the site as excluded.
func TestHopRouter_ExcludedSite(t *testing.T) {
	f := newChainFixture(t)
	f.run.Context = map[string]any{"targets": []string{"app.acme.com"}}
	gate := scanapp.NewTargetGate(scope.NewService(nil, siteExclusions{}, nil, logger.NewNop()), f.attr, zoneList{}, nil, logger.NewNop())
	scanapp.WithActScope(f.acts)(gate)
	f.s.targetGate = gate
	for _, k := range []string{"subs", "dns", "ports"} {
		f.settle(k, scanrun.StepRunStatusCompleted)
	}
	f.seed("ports", "app.acme.com", 0, nil)
	f.output("ports", "app.acme.com:443", "service", "open_port", "")
	f.output("ports", "app.acme.com:8443", "service", "open_port", "")
	f.schedule(t)
	got := f.commandTargets(t, 0)
	if slices.Contains(got, "app.acme.com:443") || slices.Contains(got, "app.acme.com") || !slices.Contains(got, "app.acme.com:8443") {
		t.Fatalf("probe targets = %q, want app.acme.com:8443 and not the https site", got)
	}
	if p := f.hops.plan(t, f.run.ID, "http"); p.Skipped[scanrun.ReasonExcluded] != 1 {
		t.Fatalf("skipped = %v, want 1 excluded", p.Skipped)
	}
}
