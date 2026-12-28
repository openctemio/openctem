package cirun

import (
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// OtherBranchScan is the newest scan of a repository on a branch that is not
// its default branch. Coverage counts the default branch only; this says that
// the repository was scanned, and where.
type OtherBranchScan struct {
	Branch string
	At     time.Time
	// Capabilities the scan had, by the tools it reported. Coverage claims
	// no other capability of that branch.
	Capabilities []Capability
	// DefaultBranch is the default branch somebody or something named; empty
	// when it is not known (a connection's value is only a guess).
	DefaultBranch string
}

// BranchVerdict is the newest gate result of a pipeline that has none on the
// default branch.
type BranchVerdict struct {
	Verdict string
	Branch  string
	// Request: the result is a pull or merge request's, not a branch's.
	Request bool
	At      time.Time
}

// Gate is the verdict in the words of a pipeline's gate.
func (v BranchVerdict) Gate() Gate { return gateOf(v.Verdict) }

// NeedsOtherBranch reports whether a repository has no scan of its default
// branch from any executor in the coverage window.
func (r *RepositoryCoverage) NeedsOtherBranch() bool {
	for _, c := range r.Capabilities {
		if c.State != CoverageNever {
			return false
		}
	}
	return true
}

// WithoutDefaultVerdict returns the ids of the pipelines that have no gate
// result on the default branch.
func WithoutDefaultVerdict(ps []*Pipeline) []shared.ID {
	var out []shared.ID
	for _, p := range ps {
		if p.LastDefaultVerdict == "" {
			out = append(out, p.ID)
		}
	}
	return out
}
