package unit

// GET /scope/stats coverage (research/53 S-3): counted over the caller's
// data scope, failing closed when the scope cannot be resolved.

import (
	"context"
	"errors"
	"testing"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type recordingCoverage struct {
	tenant shared.ID
	scope  *shared.DataScope
	out    scopedom.InventoryCoverage
}

func (r *recordingCoverage) CountCoverage(_ context.Context, tenantID shared.ID, ds *shared.DataScope) (scopedom.InventoryCoverage, error) {
	r.tenant, r.scope = tenantID, ds
	return r.out, nil
}

type fixedDataScope struct {
	ds  *shared.DataScope
	err error
}

func (f fixedDataScope) Resolve(context.Context, shared.ID) (*shared.DataScope, error) {
	return f.ds, f.err
}

func TestScopeStats_CoverageUsesTheCallersDataScope(t *testing.T) {
	tenantID, user := shared.NewID(), shared.NewID()
	svc, _, _, _ := newTestScopeService()
	counter := &recordingCoverage{out: scopedom.InventoryCoverage{InternetFacing: 3, InScope: 1, Internal: 4}}
	ds := &shared.DataScope{TenantID: tenantID, UserID: user}
	svc.SetCoverage(counter, fixedDataScope{ds: ds})

	stats, err := svc.GetStats(context.Background(), tenantID.String())
	if err != nil {
		t.Fatal(err)
	}
	if counter.tenant != tenantID || counter.scope != ds {
		t.Fatalf("counted for %v scope %+v", counter.tenant, counter.scope)
	}
	if stats.Coverage != 33.33 || stats.Inventory != counter.out {
		t.Fatalf("stats = %+v", stats)
	}
}

// The figures say whether they cover only the caller's part.
func TestScopeStats_SaysWhenTheFiguresAreTheCallersPart(t *testing.T) {
	tenantID, user := shared.NewID(), shared.NewID()
	for name, c := range map[string]struct {
		ds   *shared.DataScope
		want bool
	}{
		"member limited to scope rows": {&shared.DataScope{TenantID: tenantID, UserID: user}, true},
		"administrator":                {&shared.DataScope{TenantID: tenantID, UserID: user, Unrestricted: true}, false},
		"no user":                      {nil, false},
	} {
		svc, _, _, _ := newTestScopeService()
		svc.SetCoverage(&recordingCoverage{}, fixedDataScope{ds: c.ds})
		stats, err := svc.GetStats(context.Background(), tenantID.String())
		if err != nil {
			t.Fatal(err)
		}
		if stats.Scoped != c.want {
			t.Errorf("%s: scoped = %v, want %v", name, stats.Scoped, c.want)
		}
	}
}

// Without a data scope resolver, or when it fails, nothing is counted: a
// restricted caller must never get tenant-wide numbers.
func TestScopeStats_CoverageFailsClosed(t *testing.T) {
	tenantID := shared.NewID()
	svc, _, _, _ := newTestScopeService()
	counter := &recordingCoverage{out: scopedom.InventoryCoverage{InternetFacing: 9, InScope: 9}}

	svc.SetCoverage(counter, nil)
	if _, err := svc.GetStats(context.Background(), tenantID.String()); err == nil {
		t.Fatal("coverage counted with no data scope resolver")
	}
	svc.SetCoverage(counter, fixedDataScope{err: errors.New("db down")})
	if _, err := svc.GetStats(context.Background(), tenantID.String()); err == nil {
		t.Fatal("coverage counted when the data scope lookup failed")
	}
	if !counter.tenant.IsZero() {
		t.Fatal("the counter ran")
	}
}

func TestInventoryCoveragePercent(t *testing.T) {
	for _, c := range []struct {
		in   scopedom.InventoryCoverage
		want float64
	}{
		{scopedom.InventoryCoverage{}, 0},
		{scopedom.InventoryCoverage{InternetFacing: 4, InScope: 4}, 100},
		{scopedom.InventoryCoverage{InternetFacing: 3, InScope: 2}, 66.67},
		{scopedom.InventoryCoverage{InternetFacing: 0, InScope: 2, Internal: 5}, 0},
	} {
		if got := c.in.Percent(); got != c.want {
			t.Errorf("%+v: %v, want %v", c.in, got, c.want)
		}
	}
}

func TestInventoryCoverageNotCovered(t *testing.T) {
	cases := []struct {
		in   scopedom.InventoryCoverage
		want int64
	}{
		{scopedom.InventoryCoverage{}, 0},
		{scopedom.InventoryCoverage{InternetFacing: 10, InScope: 6, Excluded: 1, Internal: 7}, 3},
		{scopedom.InventoryCoverage{InternetFacing: 4, InScope: 4}, 0},
		// Counts never go below zero, even from inconsistent inputs.
		{scopedom.InventoryCoverage{InternetFacing: 1, InScope: 1, Excluded: 1}, 0},
	}
	for _, c := range cases {
		if got := c.in.NotCovered(); got != c.want {
			t.Errorf("%+v: %d, want %d", c.in, got, c.want)
		}
	}
}
