package scope

import (
	"slices"

	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// Out of scope as a stored state (RFC-054 §23). An asset is out of scope
// when an exclusion in effect matches it (any kind, temporary included), the
// organization marked it not its own, or it is archived. Which reasons hide
// the asset and its findings from the default views and figures is decided by
// the SQL function out_of_scope_hides: every one but do_not_scan. The state
// never authorizes a scan and never widens what a member may read.

// OutOfScopeKind is why an asset is out of scope (assets.out_of_scope_kind).
type OutOfScopeKind string

// Out-of-scope kinds. An asset with several reasons takes one that hides over
// one that does not, then the first in this order, the most final first.
const (
	OutOfScopeNotOurs   OutOfScopeKind = "not_ours"
	OutOfScopeRetired   OutOfScopeKind = "retired"
	OutOfScopeArchived  OutOfScopeKind = "archived"
	OutOfScopeDoNotScan OutOfScopeKind = "do_not_scan"
)

// AsksForOutOfScopeOnly says whether a filter lists what is out of scope and
// nothing else: such a list also says how many rows each reason hides.
func AsksForOutOfScopeOnly(spec *filterspec.Spec) bool {
	if spec == nil {
		return false
	}
	return slices.ContainsFunc(spec.Leaves(), func(l *filterspec.Leaf) bool {
		return l.Field == OutOfScopeFilter && l.Op == filterspec.OpEq && slices.Contains(l.Values, any(OutOfScopeOnly))
	})
}

// OutOfScopeFilterSQL is the predicate of each value over flag, a constant
// boolean SQL expression that says the row's asset is out of scope.
func OutOfScopeFilterSQL(flag string) map[string]string {
	return map[string]string{
		OutOfScopeExclude: "NOT " + flag,
		OutOfScopeOnly:    flag,
		OutOfScopeInclude: "TRUE",
	}
}
