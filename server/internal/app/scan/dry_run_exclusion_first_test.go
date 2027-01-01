package scan

import (
	"context"
	"testing"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A private address inside an active exclusion, with no scan zone to reach
// it, is answered with the exclusion: the organization's "never touch" rule
// is the reason that matters, and a zone would change nothing. It stays
// refused either way.
func TestDryRun_ExclusionIsNamedBeforeTheMissingZone(t *testing.T) {
	svc := &Service{
		scopeExclusions: &stubExclusions{values: map[string]bool{"10.20.3.7": true}},
		attributionGate: &stubGate{}, logger: logger.NewNop(), zones: &gateZones{},
	}
	for _, scopeOnly := range []bool{false, true} {
		out, err := svc.DryRun(context.Background(), DryRunInput{
			TenantID: shared.NewID(), Targets: []string{"10.20.3.7", "10.20.3.8"}, ScopeOnly: scopeOnly,
		})
		if err != nil {
			t.Fatal(err)
		}
		got := resultsByTarget(out.Results)
		if r := got["10.20.3.7"]; r.Allowed || r.Code != scopedom.RefusalExcluded {
			t.Fatalf("scopeOnly=%v excluded address: allowed=%v code=%q, want excluded", scopeOnly, r.Allowed, r.Code)
		}
		if r := got["10.20.3.8"]; r.Allowed || r.Code != scopedom.RefusalZoneNone {
			t.Fatalf("scopeOnly=%v other address: allowed=%v code=%q, want zone_none", scopeOnly, r.Allowed, r.Code)
		}
	}
}

func TestDryRun_NoExclusionFilterKeepsTheZoneAnswer(t *testing.T) {
	svc := &Service{attributionGate: &stubGate{}, logger: logger.NewNop(), zones: &gateZones{}}
	out, err := svc.DryRun(context.Background(), DryRunInput{TenantID: shared.NewID(), Targets: []string{"10.20.3.7"}})
	if err != nil {
		t.Fatal(err)
	}
	if r := resultsByTarget(out.Results)["10.20.3.7"]; r.Allowed || r.Code != scopedom.RefusalZoneNone {
		t.Fatalf("allowed=%v code=%q, want zone_none", r.Allowed, r.Code)
	}
}
