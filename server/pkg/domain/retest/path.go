package retest

// PathMatch is how a retest's network path compares with the path of the scan
// that last saw the finding (docs/specs/proxy-pool-destination.md, R17). An
// internal address reached another way may be another machine.
type PathMatch string

const (
	// PathSame: the same way, or a public target, where the way does not
	// matter.
	PathSame PathMatch = "same"
	// PathDifferent: another way.
	PathDifferent PathMatch = "different"
	// PathUnknown: the way of the scan or of the retest is not known.
	PathUnknown PathMatch = "unknown"
)

// The sentence a finding's timeline gets when a retest that found nothing
// cannot be compared with the scan.
const (
	pathDifferentReason = "This retest took another network path than the scan that last saw the finding, so it does not prove a fix."
	pathUnknownReason   = "It is not known whether this retest took the same network path as the scan that last saw the finding, so it does not prove a fix."
)

// FoundNothing reports whether the outcome says the problem was not seen.
func (o Outcome) FoundNothing() bool {
	return o == OutcomeConfirmedFixed || o == OutcomeNotReproduced
}

// ApplyNetworkPath weighs a verdict that found nothing against the path the
// retest took. On another or an unknown path an automatic retest is
// inconclusive; a retest a person started keeps its outcome, and its reason
// begins with what is not proven. Any value that is not PathSame counts as
// unknown unless it says different.
func ApplyNetworkPath(v Verdict, m PathMatch, t Trigger) Verdict {
	if !v.Outcome.FoundNothing() || m == PathSame {
		return v
	}
	says := pathUnknownReason
	if m == PathDifferent {
		says = pathDifferentReason
	}
	if t != TriggerManual {
		v.Outcome, v.Code, v.Reason = OutcomeInconclusive, ReasonNetworkPath, says
		return v
	}
	if v.Reason != "" {
		says += " " + v.Reason
	}
	v.Reason = says
	return v
}
