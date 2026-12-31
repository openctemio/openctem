package scope

import (
	"context"
	"testing"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A host stored as "ubuntu#10.0.0.6" is excluded by the name it reports and
// by its address, like the host "ubuntu" at that address.
func TestExclusionMatcher_NameWithAddress(t *testing.T) {
	tenantID := shared.NewID()
	props := func(ip string) map[string]any { return map[string]any{"ip_addresses": []any{ip}} }
	for _, c := range []struct {
		kind          scopedom.ExclusionType
		pattern       string
		first, second bool
	}{
		{scopedom.ExclusionTypeDomain, "ubuntu", true, true},
		{scopedom.ExclusionTypeIPAddress, "10.0.0.6", false, true},
		{scopedom.ExclusionTypeCIDR, "10.0.0.0/24", true, true},
		{scopedom.ExclusionTypeDomain, "debian", false, false},
	} {
		svc := newFilterService(&fakeExclusionRepo{active: []*scopedom.Exclusion{newTypedExclusion(t, tenantID, c.kind, c.pattern)}})
		m, err := svc.LoadExclusionMatcher(context.Background(), tenantID)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.Excluded(AssetExclusionValues("host", "ubuntu", props("10.0.0.5"))...); got != c.first {
			t.Errorf("%s: ubuntu excluded = %v, want %v", c.pattern, got, c.first)
		}
		if got := m.Excluded(AssetExclusionValues("host", "ubuntu#10.0.0.6", props("10.0.0.6"))...); got != c.second {
			t.Errorf("%s: ubuntu#10.0.0.6 excluded = %v, want %v", c.pattern, got, c.second)
		}
	}
}
