package scope

// The other names of an asset (docs/how-to/mark-out-of-scope.md, section 2).
// An exclusion of a name or a repository also leaves out the asset that had
// the name before, that an asset with the name was merged into, or that
// records it as its host name. They count for exclusions only and never put
// anything in scope, and a name found this way leads to no further asset.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/lookalike"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// OtherNameReader reads the other names of the tenant's live assets that are
// now called one of names (lower case, no trailing dot).
type OtherNameReader interface {
	OtherNames(ctx context.Context, tenantID shared.ID, names []string) ([]scopedom.OtherName, error)
}

// SetOtherNames wires the other names of assets. Without it an exclusion
// matches the present name only.
func (s *Service) SetOtherNames(r OtherNameReader) { s.others = r }

// excludedByOtherName returns, by value, the exclusion that holds another name
// of the asset the value names. Addresses are not looked up: they are part of
// DerivedAddresses. Nothing is read without an exclusion of a name or a
// repository. A failed read is an error.
func (s *Service) excludedByOtherName(ctx context.Context, tenantID shared.ID, exclusions []*scopedom.Exclusion, values []string) (map[string]scopedom.RuleRef, error) {
	if s.others == nil {
		return nil, nil
	}
	names := newNameRules(exclusions)
	var repositories []*scopedom.Exclusion
	for _, e := range exclusions {
		if e.ExclusionType() == scopedom.ExclusionTypeRepository {
			repositories = append(repositories, e)
		}
	}
	if names.empty() && len(repositories) == 0 {
		return nil, nil
	}
	valuesOf := map[string][]string{} // by asset name
	for _, v := range values {
		for _, n := range assetNamesOf(v) {
			valuesOf[n] = append(valuesOf[n], v)
		}
	}
	if len(valuesOf) == 0 {
		return nil, nil
	}
	lookup := make([]string, 0, len(valuesOf))
	for n := range valuesOf {
		lookup = append(lookup, n)
	}
	slices.Sort(lookup)
	found, err := s.others.OtherNames(ctx, tenantID, lookup)
	if err != nil {
		return nil, fmt.Errorf("other names of assets: %w", err)
	}
	out := map[string]scopedom.RuleRef{}
	for _, o := range found {
		by := exclusionOfName(o.Name, names, repositories)
		if by == nil {
			continue
		}
		ref := by.RefFor(o.Name)
		ref.OtherName, ref.KnownAs = o.Kind, o.Name
		for _, v := range valuesOf[storedForm(o.Asset)] {
			if _, seen := out[v]; !seen {
				out[v] = ref
			}
		}
	}
	return out, nil
}

// exclusionOfName is the exclusion of a name or a repository that covers name,
// or nil.
func exclusionOfName(name string, names nameRules, repositories []*scopedom.Exclusion) *scopedom.Exclusion {
	for _, f := range exclusionMatchForms(name) {
		if e := names.of(f); e != nil {
			return e
		}
	}
	for _, e := range repositories {
		if e.Matches(name) {
			return e
		}
	}
	return nil
}

// assetNamesOf is the names an asset that value stands for may have: the value,
// its host, and its canonical name as a repository. An address, or a URL or
// host:port on one, has none.
func assetNamesOf(value string) []string {
	var out []string
	add := func(n string) {
		if n = storedForm(n); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for _, f := range exclusionMatchForms(value) {
		if _, address := ipset.Parse(strings.Trim(f, "[]")); address {
			return nil
		}
		add(f)
		if n, ok := scopedom.HostName(f); ok {
			add(n)
			add(lookalike.Display(n)) // the inventory keeps the spelling a name arrived in
		}
	}
	if strings.Contains(value, "/") {
		add(asset.NormalizeName(value, asset.AssetTypeRepository, ""))
	}
	return out
}

// storedForm is the form asset names are looked up in.
func storedForm(name string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(name)), ".")
}
