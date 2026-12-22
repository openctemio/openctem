package easm

// Whether an active scope exclusion covers one asset, for the asset page's
// scan answer (GET /assets/{id}/attribution). It asks the question a scan
// asks, with the same values, so the page never offers a scan that dispatch
// would drop (scan.Service.DispatchTargets):
//
//   - the asset's own values: its name, the host of a URL or host:port, and
//     the addresses recorded on it (scope.AssetExclusionValues, as the asset
//     list's triage reads them);
//   - the addresses the tenant's inventory says the asset's name resolves to
//     (resolution relations and recorded addresses), less shared front ends
//     (scope.PropagatingAddresses), so an exclusion of a dedicated address
//     stops the names behind it, as at dispatch;
//   - the exclusions in effect (approved, active, unexpired) of the one
//     tenant, matched by scope.Service.ExcludedTargets.
//
// Every lookup is tenant-scoped. A failed lookup is an error, which the
// caller treats as "not allowed" (fail closed).

import (
	"context"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AssetExclusionMatcher reports which candidates an active exclusion matches
// (*scope.Service), failing closed.
type AssetExclusionMatcher interface {
	ExcludedTargets(ctx context.Context, tenantID string, candidates []scope.ExclusionCandidate) (map[shared.ID]bool, error)
}

// AssetExclusionAddresses maps names (lower case) to the addresses the
// tenant's asset of that name resolves to (*postgres.AttributionRepository).
type AssetExclusionAddresses interface {
	AddressesOf(ctx context.Context, tenantID shared.ID, names []string) (map[string][]string, error)
}

// AssetExclusions answers whether an active scope exclusion covers an asset.
type AssetExclusions struct {
	matcher   AssetExclusionMatcher
	addresses AssetExclusionAddresses
}

// NewAssetExclusions wires the check. The address reader may be nil (the
// asset's own values are matched alone); the matcher is required.
func NewAssetExclusions(m AssetExclusionMatcher, a AssetExclusionAddresses) *AssetExclusions {
	return &AssetExclusions{matcher: m, addresses: a}
}

// Excluded reports whether an active exclusion of the tenant covers the
// asset. An asset of another tenant is an error, never an answer.
func (x *AssetExclusions) Excluded(ctx context.Context, tenantID shared.ID, a *asset.Asset) (bool, error) {
	if x == nil || x.matcher == nil {
		return false, fmt.Errorf("asset exclusions: not wired")
	}
	if a == nil || !a.TenantID().Equals(tenantID) {
		return false, fmt.Errorf("%w: asset is not the tenant's", shared.ErrNotFound)
	}
	values := scope.AssetExclusionValues(a.Type().String(), a.Name(), a.Properties())
	if !containsFold(values, a.Name()) {
		values = append([]string{a.Name()}, values...)
	}
	if x.addresses != nil {
		if host := scopeauth.Host(a.Name()); host != "" {
			byName, err := x.addresses.AddressesOf(ctx, tenantID, []string{host})
			if err != nil {
				return false, fmt.Errorf("addresses behind the name: %w", err)
			}
			for _, addr := range scope.PropagatingAddresses(byName[host]) {
				if !containsFold(values, addr) {
					values = append(values, addr)
				}
			}
		}
	}
	cand := scope.ExclusionCandidate{ID: a.ID(), Values: values}
	hit, err := x.matcher.ExcludedTargets(ctx, tenantID.String(), []scope.ExclusionCandidate{cand})
	if err != nil {
		return false, fmt.Errorf("check scope exclusions: %w", err)
	}
	return hit[a.ID()], nil
}

func containsFold(list []string, v string) bool {
	v = strings.TrimSpace(v)
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), v) {
			return true
		}
	}
	return false
}
