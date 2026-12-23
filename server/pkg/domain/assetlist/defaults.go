package assetlist

import (
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// WithAssetDefaults returns spec narrowed to what an asset list shows by
// default: assets that are in scope. A filter that already asks for assets
// out of scope is not contradicted: out_of_scope itself, explicit ids, and
// the scope and monitoring states that mean it lift the default; the values
// status=archived and attribution=rejected add those assets to it. spec
// itself is not changed. Every read through Fields that people see goes
// through here (TestFindingReadsDeclareOutOfScope).
func WithAssetDefaults(spec *filterspec.Spec) *filterspec.Spec {
	if spec == nil {
		spec = &filterspec.Spec{}
	}
	keep := []*filterspec.Node{{Leaf: &filterspec.Leaf{
		Field: scope.OutOfScopeFilter, Op: filterspec.OpEq, Values: []any{scope.OutOfScopeExclude}}}}
	for _, l := range spec.Leaves() {
		lifts, also := asksForOutOfScope(l)
		if lifts {
			return spec
		}
		if also != nil {
			keep = append(keep, &filterspec.Node{Leaf: also})
		}
	}
	def := keep[0]
	if len(keep) > 1 {
		def = &filterspec.Node{Any: keep}
	}
	out := *spec
	out.Root = def
	if spec.Root != nil {
		out.Root = &filterspec.Node{All: []*filterspec.Node{spec.Root, def}}
	}
	return &out
}

// ListsOutOfScope says whether a list of spec can hold assets out of scope.
func ListsOutOfScope(spec *filterspec.Spec) bool {
	if spec == nil {
		return false
	}
	return slices.ContainsFunc(spec.Leaves(), func(l *filterspec.Leaf) bool {
		lifts, also := asksForOutOfScope(l)
		return also != nil || lifts && !(l.Field == scope.OutOfScopeFilter && slices.Contains(l.Values, any(scope.OutOfScopeExclude)))
	})
}

// asksForOutOfScope says whether a filter leaf lifts the default, or which
// out-of-scope assets it asks for by name.
func asksForOutOfScope(l *filterspec.Leaf) (lifts bool, also *filterspec.Leaf) {
	if l.Field == scope.OutOfScopeFilter {
		return true, nil
	}
	if l.Op != filterspec.OpIn && l.Op != filterspec.OpEq {
		return false, nil
	}
	has := func(v string) bool { return slices.Contains(l.Values, any(v)) }
	only := func(v string) *filterspec.Leaf {
		return &filterspec.Leaf{Field: l.Field, Op: filterspec.OpIn, Values: []any{v}}
	}
	switch l.Field {
	case "id":
		return true, nil
	case "scope_status":
		return has(ScopeStatusExcluded), nil
	case "monitoring_state":
		if has(string(asset.MonitoringIrrelevant)) || has(string(asset.MonitoringOutOfScope)) {
			return true, nil
		}
		if has(string(asset.MonitoringInactive)) { // inactive or archived
			return false, &filterspec.Leaf{Field: "status", Op: filterspec.OpIn, Values: []any{string(asset.StatusArchived)}}
		}
	case "status":
		if has(string(asset.StatusArchived)) {
			return false, only(string(asset.StatusArchived))
		}
	case "attribution":
		if has(string(attribution.StateRejected)) {
			return false, only(string(attribution.StateRejected))
		}
	}
	return false, nil
}
