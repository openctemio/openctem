package scan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/scope"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type recordedAddrs struct {
	list  []scopedom.RecordedAddress
	err   error
	calls int
	names []string
}

func (r *recordedAddrs) RecordedAddresses(_ context.Context, _ shared.ID, names, _ []string) ([]scopedom.RecordedAddress, error) {
	r.calls++
	r.names = names
	return r.list, r.err
}

func derivedGate(repo scopedom.ExclusionRepository, r *recordedAddrs) *Service {
	svc := splitGate(repo, nil)
	sc := scope.NewService(nil, repo, nil, logger.NewNop())
	sc.SetRecordedAddresses(r)
	svc.scopeExclusions = sc
	return svc
}

const namedAddr = "203.0.113.10"

func namedGate(t *testing.T, typ scopedom.ExclusionType, pattern string) (*Service, shared.ID, *recordedAddrs) {
	t.Helper()
	tenant := shared.NewID()
	repo := &tenantExclusionRepo{byTenant: map[shared.ID][]*scopedom.Exclusion{tenant: {approvedExclusion(t, tenant, typ, pattern)}}}
	seen := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	r := &recordedAddrs{list: []scopedom.RecordedAddress{
		{Name: "vpn.example.com", Address: namedAddr, SeenAt: seen},
		{Name: "vpn.example.com", Address: edgeAddr, SeenAt: seen}, // a shared front end
		{Name: "vpn.example.com", Address: "2001:db8::10"},
	}}
	return derivedGate(repo, r), tenant, r
}

// An excluded name leaves out its own address in every form; other names on
// the address, and a shared front end, stay.
func TestExcludedName_LeavesOutItsAddress(t *testing.T) {
	for _, pattern := range []string{"vpn.example.com", "*.example.com"} {
		svc, tenant, _ := namedGate(t, scopedom.ExclusionTypeDomain, pattern)
		svc.nameAddresses = &stubNameAddrs{byName: map[string][]string{"www.example.org": {namedAddr}}}
		out := []string{namedAddr, namedAddr + ":8443", "https://" + namedAddr + ":8443/x", "[2001:db8::10]:443", "https://[2001:db8::10]/"}
		stay := []string{"203.0.113.11", edgeAddr, "www.example.org", "https://www.example.org/a"}
		got, err := svc.ResolveDispatchTargets(context.Background(), triggerInput(tenant, slices.Concat(out, stay)...))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.Allowed, stay) || !slices.Equal(got.Excluded, out) {
			t.Fatalf("%s: allowed %v, excluded %v", pattern, got.Allowed, got.Excluded)
		}
		why := got.DerivedReason(namedAddr)
		if !strings.Contains(why, pattern) || !strings.HasSuffix(why, "resolves to this address (last seen on 2026-12-20)") || strings.Contains(why, "vpn") != (pattern == "vpn.example.com") {
			t.Fatalf("%s: reason %q", pattern, why)
		}
		if got.DerivedReason("[2001:db8::10]:443") == "" || got.DerivedReason(edgeAddr) != "" {
			t.Fatalf("%s: reasons %v", pattern, got.Derived)
		}
	}
}

func TestExcludedName_CutsRanges(t *testing.T) {
	svc, tenant, _ := namedGate(t, scopedom.ExclusionTypeSubdomain, "vpn.example.com")
	got, err := svc.ResolveDispatchTargets(context.Background(), triggerInput(tenant, "203.0.113.8/29", "203.0.113.10/32"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"203.0.113.8/31", "203.0.113.11", "203.0.113.12/30"}; !slices.Equal(got.Allowed, want) || !slices.Equal(got.Excluded, []string{"203.0.113.10/32"}) {
		t.Fatalf("allowed %v excluded %v, want %v", got.Allowed, got.Excluded, want)
	}
	detail := svc.ExplainExcluded(context.Background(), tenant, got)
	if len(detail) != 2 || len(detail[0].Rules) != 1 || len(detail[1].Rules) != 1 || detail[1].Rules[0].ResolvedName != "vpn.example.com" || detail[1].RemovedAddresses != 1 {
		t.Fatalf("detail %+v", detail)
	}
	// A path that does not cut leaves the range out whole.
	in := triggerInput(tenant, "203.0.113.8/29")
	in.SplitRanges = false
	if got, err = svc.ResolveDispatchTargets(context.Background(), in); err != nil || len(got.Allowed) != 0 {
		t.Fatalf("not cut: allowed %v (%v)", got.Allowed, err)
	}
	// The job of a neighbor piece carries the address.
	excl, err := svc.JobExclusions(context.Background(), tenant, []string{"203.0.113.12/30"})
	if err != nil || !slices.Equal(excl, []string{"203.0.113.10/32"}) {
		t.Fatalf("job exclusions %v (%v)", excl, err)
	}
}

// Only an exclusion of a name, in effect, says something about its address.
func TestExcludedName_OnlyNamesDerive(t *testing.T) {
	for typ, pattern := range map[scopedom.ExclusionType]string{
		scopedom.ExclusionTypeURL:        "https://vpn.example.com",
		scopedom.ExclusionTypeRepository: "vpn.example.com/org/*",
		scopedom.ExclusionTypeIPAddress:  "198.51.100.1",
	} {
		svc, tenant, r := namedGate(t, typ, pattern)
		got, err := svc.ResolveDispatchTargets(context.Background(), triggerInput(tenant, namedAddr))
		if err != nil || !slices.Equal(got.Allowed, []string{namedAddr}) || r.calls != 0 {
			t.Errorf("%s %s: allowed %v, %d lookups (%v)", typ, pattern, got.Allowed, r.calls, err)
		}
	}
	tenant := shared.NewID()
	pending, err := scopedom.NewExclusion(tenant, scopedom.ExclusionTypeDomain, "vpn.example.com", "test", nil, "tester")
	if err != nil {
		t.Fatal(err)
	}
	svc := derivedGate(&tenantExclusionRepo{byTenant: map[shared.ID][]*scopedom.Exclusion{tenant: {pending}}},
		&recordedAddrs{list: []scopedom.RecordedAddress{{Name: "vpn.example.com", Address: namedAddr}}})
	if got, err := svc.ResolveDispatchTargets(context.Background(), triggerInput(tenant, namedAddr)); err != nil || len(got.Allowed) != 1 {
		t.Errorf("a pending exclusion: allowed %v (%v)", got.Allowed, err)
	}
}

func TestExcludedName_FailedReadDispatchesNothing(t *testing.T) {
	svc, tenant, r := namedGate(t, scopedom.ExclusionTypeDomain, "vpn.example.com")
	r.err = errors.New("db down")
	for _, target := range []string{"198.51.100.7", "https://198.51.100.7/", "198.51.100.0/24"} {
		if got, err := svc.ResolveDispatchTargets(context.Background(), triggerInput(tenant, target)); !errors.Is(err, scope.ErrDerivedUnavailable) {
			t.Errorf("%s: %+v (%v)", target, got, err)
		}
	}
	if excl, err := svc.JobExclusions(context.Background(), tenant, []string{"198.51.100.0/24"}); err == nil {
		t.Errorf("job exclusions %v", excl)
	}
	if err := svc.refuseExcluded(context.Background(), tenant, []string{"198.51.100.7"}); err == nil {
		t.Error("a command is created")
	}
}

// One read for one dispatch, none for a list of names.
func TestExcludedName_ReadOnce(t *testing.T) {
	svc, tenant, r := namedGate(t, scopedom.ExclusionTypeDomain, "vpn.example.com")
	if _, err := svc.ResolveDispatchTargets(context.Background(), triggerInput(tenant, "a.example.org", "https://b.example.org/")); err != nil || r.calls != 0 {
		t.Fatalf("names only: %d lookups (%v)", r.calls, err)
	}
	// Nor for the claim re-check and a chained step of a job on names.
	recheck := DispatchTargetsInput{TenantID: tenant, Targets: []string{"a.example.org", "b.example.org:443"},
		Job: &scopedom.JobShape{Tool: "nuclei"}, Path: "claim_recheck", AllowNonNetworkTargets: true, SkipZoneRouting: true}
	hop := DispatchTargetsInput{TenantID: tenant, Targets: []string{"a.example.org", "https://b.example.org/x"}, SkipZoneRouting: true}
	svc.attributionGate = &constraintGate{} // the port and path limit check of a job
	for _, in := range []DispatchTargetsInput{recheck, hop} {
		if got, err := svc.ResolveDispatchTargets(context.Background(), in); err != nil || len(got.Allowed) != 2 || r.calls != 0 {
			t.Fatalf("names only (%s): %+v, %d lookups (%v)", in.Path, got, r.calls, err)
		}
	}
	ctx := WithExclusionMemo(context.Background(), tenant)
	if _, err := svc.ResolveDispatchTargets(ctx, triggerInput(tenant, "203.0.113.0/24", "198.51.100.7")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.JobExclusions(ctx, tenant, []string{"203.0.113.0/25"}); err != nil || r.calls != 1 {
		t.Fatalf("%d lookups (%v)", r.calls, err)
	}
	if !slices.Equal(r.names, []string{"vpn.example.com"}) {
		t.Fatalf("read %v", r.names)
	}
}

func TestExcludedName_TooManyPiecesNamesTheExclusion(t *testing.T) {
	tenant := shared.NewID()
	repo := &tenantExclusionRepo{byTenant: map[shared.ID][]*scopedom.Exclusion{tenant: {
		approvedExclusion(t, tenant, scopedom.ExclusionTypeDomain, "one.example.org"),
		approvedExclusion(t, tenant, scopedom.ExclusionTypeDomain, "*.many.example.com"),
	}}}
	r := &recordedAddrs{list: []scopedom.RecordedAddress{{Name: "one.example.org", Address: "198.18.0.1"}}}
	for i := range 5000 {
		r.list = append(r.list, scopedom.RecordedAddress{Name: fmt.Sprintf("h%d.many.example.com", i), Address: fmt.Sprintf("198.18.%d.%d", (i*4+2)/256, (i*4+2)%256)})
	}
	svc := derivedGate(repo, r)
	_, err := svc.ResolveDispatchTargets(context.Background(), triggerInput(tenant, "198.18.0.0/16"))
	var de *shared.DomainError
	if !errors.As(err, &de) || de.Code != CodeRangeTooFragmented || !strings.Contains(de.Message, "*.many.example.com") {
		t.Fatalf("got %v", err)
	}
}

func TestExcludedName_CommandRefusalSaysWhy(t *testing.T) {
	svc, tenant, _ := namedGate(t, scopedom.ExclusionTypeDomain, "vpn.example.com")
	err := svc.refuseExcluded(context.Background(), tenant, []string{namedAddr})
	if err == nil || !strings.Contains(err.Error(), "vpn.example.com is excluded and resolves to this address") {
		t.Fatalf("got %v", err)
	}
}

// Another organization's exclusion reaches nothing here.
func TestExcludedName_PerTenant(t *testing.T) {
	svc, _, r := namedGate(t, scopedom.ExclusionTypeDomain, "vpn.example.com")
	got, err := svc.ResolveDispatchTargets(context.Background(), triggerInput(shared.NewID(), namedAddr))
	if err != nil || len(got.Allowed) != 1 || r.calls != 0 {
		t.Fatalf("allowed %v, %d lookups (%v)", got.Allowed, r.calls, err)
	}
}
