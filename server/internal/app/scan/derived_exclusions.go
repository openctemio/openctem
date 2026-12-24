package scan

// Addresses an excluded name resolves to (scope.DerivedAddresses) in the
// target gate. They are left out as a bare address, a URL or host:port on it,
// and as a cut in a range. Names are never tested against them: another name
// on such an address stays in scope.

import (
	"context"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/scope"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// DerivedAddressSource returns the addresses the tenant's name exclusions
// leave out. The scope service implements it.
type DerivedAddressSource interface {
	DerivedAddresses(ctx context.Context, tenantID string) (*scope.DerivedAddresses, error)
}

var _ DerivedAddressSource = (*scope.Service)(nil)

// loadDerived reads the derived addresses (nil: the exclusion filter has
// none). A failed read is an error: nothing is dispatched.
func (s *Service) loadDerived(ctx context.Context, tenantID shared.ID) (*scope.DerivedAddresses, error) {
	src, ok := s.scopeExclusions.(DerivedAddressSource)
	if !ok {
		return nil, nil
	}
	d, err := derivedAddresses(ctx, src, tenantID)
	if err != nil {
		return nil, fmt.Errorf("scope exclusion check failed, nothing dispatched: %w", err)
	}
	return d, nil
}

// addressesOfTarget is the address or range a target names, also as the host
// of a URL or host:port.
func addressesOfTarget(t string) (ipset.Range, bool) {
	for _, f := range scopedom.ExclusionForms(t) {
		if r, ok := ipset.Parse(strings.Trim(f, "[]")); ok {
			return r, true
		}
	}
	return ipset.Range{}, false
}

// excludedByName returns, by target, the exclusions of a name that leave the
// target out because the name resolves to its address (to one of them, for a
// range that was not cut). Nothing is read when no target names an address.
func (s *Service) excludedByName(ctx context.Context, tenantID shared.ID, targets []string) (map[string][]scopedom.RuleRef, error) {
	at := map[string]ipset.Range{}
	for _, t := range targets {
		if r, ok := addressesOfTarget(t); ok {
			at[t] = r
		}
	}
	if len(at) == 0 {
		return nil, nil
	}
	derived, err := s.loadDerived(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := map[string][]scopedom.RuleRef{}
	for t, r := range at {
		if refs, _ := derived.Causes(r, maxDerivedRules); len(refs) > 0 {
			out[t] = refs
		}
	}
	return out, nil
}

// maxDerivedRules bounds the exclusions named for one target.
const maxDerivedRules = 5

// DerivedReason says why target was left out by an exclusion of a name, or
// "" when another rule did.
func (d *DispatchTargets) DerivedReason(target string) string {
	if d == nil {
		return ""
	}
	if refs := d.Derived[target]; len(refs) > 0 {
		return refs[0].ResolvedText()
	}
	return ""
}

// addDerived records the exclusions of a name that leave out part of r.
func (d *DispatchTargets) addDerived(target string, derived *scope.DerivedAddresses, r ipset.Range) {
	if refs, _ := derived.Causes(r, maxDerivedRules); len(refs) > 0 {
		if d.Derived == nil {
			d.Derived = map[string][]scopedom.RuleRef{}
		}
		d.Derived[target] = refs
	}
}

// mostPieces names the exclusion of a name that cuts targets in the most
// places ("" when none does).
func mostPieces(derived *scope.DerivedAddresses, ranges []ipset.Range) string {
	total := map[string]int{}
	for _, r := range ranges {
		_, count := derived.Causes(r, 0)
		for p, n := range count {
			total[p] += n
		}
	}
	best := ""
	for p, n := range total {
		if best == "" || n > total[best] || (n == total[best] && p < best) {
			best = p
		}
	}
	return best
}
