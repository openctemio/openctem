package scanrun

import (
	"context"
	"slices"
	"strings"
	"testing"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// siteExclusions is the real scope service over fixed URL exclusions.
type siteExclusions struct {
	scopedom.ExclusionRepository
	pattern string
}

func (r siteExclusions) ListActive(_ context.Context, tenantID shared.ID) ([]*scopedom.Exclusion, error) {
	e, err := scopedom.NewExclusion(tenantID, scopedom.ExclusionTypeURL, r.pattern, "test", nil, "requester")
	if err == nil {
		err = e.Approve("approver")
	}
	return []*scopedom.Exclusion{e}, err
}

func (f *chainFixture) exclude(pattern string) {
	gate := scanapp.NewTargetGate(scope.NewService(nil, siteExclusions{pattern: pattern}, nil, logger.NewNop()), f.attr, zoneList{}, nil, logger.NewNop())
	scanapp.WithActScope(f.acts)(gate)
	f.s.targetGate = gate
}

// The HTTP probe after a port scan gets no port of a host whose https site is
// excluded, and every port of another host; the plan records what it left out.
func TestHopRouter_ExcludedSite(t *testing.T) {
	f := newChainFixture(t)
	f.run.Context = map[string]any{"targets": []string{"app.acme.com", "www.acme.com"}}
	f.exclude("https://app.acme.com/*")
	for _, k := range []string{"subs", "dns", "ports"} {
		f.settle(k, scanrun.StepRunStatusCompleted)
	}
	f.seed("ports", "app.acme.com", 0, nil)
	f.output("ports", "app.acme.com:443", "service", "open_port", "")
	f.output("ports", "app.acme.com:8443", "service", "open_port", "")
	f.output("ports", "www.acme.com:8443", "service", "open_port", "")
	f.schedule(t)
	got := f.allCommandTargets(t)
	if !slices.Contains(got, "www.acme.com:8443") || slices.ContainsFunc(got, func(x string) bool { return strings.HasPrefix(x, "app.") }) {
		t.Fatalf("probe targets = %q, want www.acme.com and nothing on app.acme.com", got)
	}
	if p := f.hops.plan(t, f.run.ID, "http"); p.Skipped[scanrun.ReasonExcluded] < 2 {
		t.Fatalf("skipped = %v, want both ports of app.acme.com excluded", p.Skipped)
	}
}

// The probe asks for no PDF, so it keeps a host of which those are excluded.
func TestHopRouter_ProbeKeepsHostOfAPatternItNeverAsks(t *testing.T) {
	f := newChainFixture(t)
	f.run.Context = map[string]any{"targets": []string{"app.acme.com"}}
	f.exclude("https://app.acme.com/*.pdf")
	for _, k := range []string{"subs", "dns", "ports"} {
		f.settle(k, scanrun.StepRunStatusCompleted)
	}
	f.output("ports", "app.acme.com:443", "service", "open_port", "")
	f.schedule(t)
	if got := f.allCommandTargets(t); !slices.Contains(got, "app.acme.com:443") {
		t.Fatalf("probe targets = %q, want app.acme.com:443", got)
	}
}

// Hosts with an excluded path get a probe job of their own, so that only that
// job follows no redirect.
func TestHopRouter_ExcludedPathHasItsOwnJob(t *testing.T) {
	f := newChainFixture(t)
	f.run.Context = map[string]any{"targets": []string{"app.acme.com", "www.acme.com"}}
	f.exclude("https://app.acme.com/admin")
	for _, k := range []string{"subs", "dns", "ports"} {
		f.settle(k, scanrun.StepRunStatusCompleted)
	}
	for _, h := range []string{"app.acme.com", "www.acme.com"} {
		f.output("ports", h+":80", "service", "open_port", "")
		f.output("ports", h+":443", "service", "open_port", "")
	}
	f.schedule(t)
	if len(f.cmds.created) != 2 {
		t.Fatalf("%d probe job(s), want 2", len(f.cmds.created))
	}
	for i, host := range []string{"www.acme.com", "app.acme.com"} {
		got := f.commandTargets(t, i)
		if !slices.Contains(got, host+":80") || !slices.Contains(got, host+":443") ||
			slices.ContainsFunc(got, func(x string) bool { return !strings.HasPrefix(x, host) }) {
			t.Errorf("job %d has %q, want both ports of %s only", i, got, host)
		}
	}
}

// A site that answers http with a redirect to https is found by asking its https
// port, not by following the redirect: the templates get the https site when the
// probe followed nothing.
func TestHopRouter_RedirectToHTTPSReachesTheNextStep(t *testing.T) {
	f := newChainFixture(t)
	f.run.Context = map[string]any{"targets": []string{"app.acme.com"}}
	f.exclude("https://app.acme.com/admin")
	step := &scanworkflow.Step{ID: shared.NewID(), StepKey: "vulns", Tool: "nuclei", StepOrder: 5,
		DependsOn: []string{"http"}, Condition: scanworkflow.AlwaysCondition()}
	f.tpl.Steps = append(f.tpl.Steps, step)
	sr := scanrun.NewStepRun(f.run.ID, step.ID, step.StepKey, step.StepOrder, 0)
	f.sr["vulns"], f.store.rows["vulns"] = sr.ID, *sr
	f.run.StepRuns = append(f.run.StepRuns, sr)
	f.run.TotalSteps++
	f.s.toolRepo = platformTools{names: map[string]bool{"subfinder": true, "dnsx": true, "naabu": true, "httpx": true, "nuclei": true}}
	for _, k := range []string{"subs", "dns", "ports"} {
		f.settle(k, scanrun.StepRunStatusCompleted)
	}
	f.output("ports", "app.acme.com:80", "service", "open_port", "")
	f.output("ports", "app.acme.com:443", "service", "open_port", "")
	f.schedule(t)
	if got := f.commandTargets(t, 0); !slices.Contains(got, "app.acme.com:80") || !slices.Contains(got, "app.acme.com:443") {
		t.Fatalf("probe targets = %q, want both ports", got)
	}
	// http answered 301, https 200.
	f.settle("http", scanrun.StepRunStatusCompleted)
	f.output("http", "http://app.acme.com", "service", "http", "")
	f.output("http", "https://app.acme.com", "service", "http", "")
	f.schedule(t)
	if got := f.commandTargets(t, len(f.cmds.created)-1); !slices.Contains(got, "https://app.acme.com") {
		t.Fatalf("template targets = %q, want https://app.acme.com", got)
	}
}
