package cirun

// Why a branch's number of findings says nothing next to the default
// branch's (GET /repositories/{id}/branches, not_comparable_reason).
const (
	NotComparablePartial           = "partial"
	NotComparableUploadRefused     = "upload_refused"
	NotComparableNeverScanned      = "never_scanned"
	NotComparableDifferentTools    = "different_tools"
	NotComparableDefaultNotScanned = "default_not_scanned"
	NotComparableDefaultIncomplete = "default_incomplete"
	NotComparableNotJudged         = "not_judged"
	NotComparableDefaultNotJudged  = "default_not_judged"
)

// BranchScan is the last CI run that reported on a branch.
type BranchScan struct {
	// ChangeOnly: a pull or merge request, which scans its change.
	ChangeOnly bool
	// ResultsMissing: a scan of the run failed or its results were not
	// stored, so the branch's findings are fewer than the code has.
	ResultsMissing bool
	// NotJudged: the run has no result yet. More reports may follow, and
	// whether its scans worked is known only with the result.
	NotJudged bool
	// Tools are the names of the tools whose results were stored.
	Tools []string
}

// NotComparableReason says why the findings of a branch cannot be compared
// with the default branch's, or "" when they can: both were scanned whole by
// the same tools, everything was stored and the runs have their result. nil: no run reported on it.
func NotComparableReason(def, b *BranchScan) string {
	switch {
	case def == nil:
		return NotComparableDefaultNotScanned
	case def.ResultsMissing:
		return NotComparableDefaultIncomplete
	case def.NotJudged:
		return NotComparableDefaultNotJudged
	case b == nil:
		return NotComparableNeverScanned
	case b.ChangeOnly:
		return NotComparablePartial
	case b.ResultsMissing:
		return NotComparableUploadRefused
	case b.NotJudged:
		return NotComparableNotJudged
	}
	has := make(map[string]bool, len(b.Tools))
	for _, t := range b.Tools {
		has[t] = true
	}
	for _, t := range def.Tools {
		if !has[t] {
			return NotComparableDifferentTools
		}
		delete(has, t)
	}
	if len(has) > 0 {
		return NotComparableDifferentTools
	}
	return ""
}
