package scope

import (
	"slices"

	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// Out of scope as a stored state (RFC-054 §23). An asset is out of scope
// when an exclusion in effect matches it (any kind, temporary included), the
// organization marked it not its own, or it is archived. Which reasons hide
// the asset and its findings from the default views and figures is decided by
// the SQL function out_of_scope_hides: not ours, retired and archived. The state
// never authorizes a scan and never widens what a member may read.

// OutOfScopeKind is why an asset is out of scope (assets.out_of_scope_kind).
type OutOfScopeKind string

// Out-of-scope kinds. An asset with several reasons takes one that hides over
// one that does not, then the first in this order, the most final first.
const (
	OutOfScopeNotOurs  OutOfScopeKind = "not_ours"
	OutOfScopeRetired  OutOfScopeKind = "retired"
	OutOfScopeArchived OutOfScopeKind = "archived"
	// Archived or retired by a person, then reported again by a source: shown,
	// with the question whether it stays hidden.
	OutOfScopeRetiredSeen  OutOfScopeKind = "retired_seen"
	OutOfScopeArchivedSeen OutOfScopeKind = "archived_seen"
	OutOfScopeDoNotScan    OutOfScopeKind = "do_not_scan"
)

// EffectState is how far an organization's out-of-scope changes are applied.
type EffectState struct {
	// Applying: the last change is not fully applied yet, or no pass has
	// finished yet and there is something to apply.
	Applying bool
	// Failing: the last pass failed; the flags keep their last values and the
	// next pass tries again.
	Failing bool
}

// FlagMoves is what one flag batch changed.
type FlagMoves struct {
	Out     int // assets that went out of scope
	Back    int // assets back in scope
	Changed int // assets still out of scope, for another reason
}

// Total is how many assets the batch moved.
func (m FlagMoves) Total() int { return m.Out + m.Back + m.Changed }

// Add adds another batch.
func (m *FlagMoves) Add(o FlagMoves) {
	m.Out += o.Out
	m.Back += o.Back
	m.Changed += o.Changed
}

// OutOfScopeFilter is the filter of every list whose rows hang off an asset:
// what to do with rows of assets hidden as out of scope. Without it they are
// left out.
const OutOfScopeFilter = "out_of_scope"

// Values of OutOfScopeFilter.
const (
	OutOfScopeExclude = "exclude"
	OutOfScopeOnly    = "only"
	OutOfScopeInclude = "include"
)

// OutOfScopeFilterValues lists the values, the default first.
func OutOfScopeFilterValues() []string {
	return []string{OutOfScopeExclude, OutOfScopeOnly, OutOfScopeInclude}
}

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
