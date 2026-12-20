package scan

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A scope-only dry run (a caller who may read scope but not start scans)
// resolves nothing, and a name that does not resolve answers exactly like
// one that resolves: the check is no DNS oracle. The routed dry run still
// tells them apart.
func TestDryRun_ScopeOnlyResolvesNothing(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	calls := 0
	svc := &Service{
		scopeExclusions: &stubExclusions{}, attributionGate: &stubGate{}, logger: logger.NewNop(),
		zones:        &gateZones{zones: []*scanzone.Zone{mustZone(t, tenant, "office", []string{"10.0.0.0/24"}, shared.NewID())}},
		zoneResolver: mapResolver{addrs: map[string][]string{"up.example.com": {"203.0.113.7"}}, calls: &calls},
	}
	in := DryRunInput{TenantID: tenant, Targets: []string{"gone.example.com", "up.example.com"}, ScopeOnly: true}
	out, err := svc.DryRun(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("scope-only dry run sent %d DNS lookups, want none", calls)
	}
	got := resultsByTarget(out.Results)
	gone, up := got["gone.example.com"], got["up.example.com"]
	if gone.Allowed != up.Allowed || gone.Code != up.Code || gone.ZoneID != up.ZoneID {
		t.Fatalf("scope-only answers differ by DNS: gone=%+v up=%+v", gone, up)
	}

	in.ScopeOnly = false
	out, err = svc.DryRun(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Fatal("the routed dry run should resolve names (zones exist)")
	}
	if c := resultsByTarget(out.Results)["gone.example.com"].Code; c != scopedom.RefusalUnresolved {
		t.Fatalf("routed dry run: gone.example.com code %q, want unresolved", c)
	}
}
