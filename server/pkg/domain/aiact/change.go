package aiact

// ChangeMode is where the person of a connection confirms its changes. Its
// strings are stored (mcp_oauth_grants.change_mode).
type ChangeMode string

const (
	ChangeOnPage ChangeMode = "page" // on our page, one by one
	ChangeInApp  ChangeMode = "app"  // inside the connected application
	ChangeAtOnce ChangeMode = "none" // not asked
)

// Answer is a yes or no a caller states about an act. Nothing stated is
// Unknown, which never makes a decision easier.
type Answer uint8

const (
	Unknown Answer = iota
	No
	Yes
)

// Facts are what only the caller knows about one act.
type Facts struct {
	// Records is how many records the act changes; 0 is not known.
	Records int
	// Dismisses: the act closes a finding without a fix (false positive,
	// accepted risk, duplicate, lower priority to nothing).
	Dismisses Answer
	// Critical: at least one of the records is Critical.
	Critical Answer
	// Recoverable: what the act removes can be brought back.
	Recoverable Answer
}

// MaxRecords is the most records one act may change and still be confirmed
// somewhere other than our page.
const MaxRecords = 200

// ChangeModeOf is the change mode that counts for a stored value. Only a
// person's own connection has a choice.
func ChangeModeOf(stored string, personConnection bool) ChangeMode {
	switch m := ChangeMode(stored); {
	case !personConnection:
		return ChangeOnPage
	case m == ChangeInApp, m == ChangeAtOnce:
		return m
	default:
		return ChangeOnPage
	}
}

// confirmedOnPage reports whether an act that asks is confirmed on our page
// whatever the change mode: the fixed list, and every act whose facts do not
// show it is safe to confirm elsewhere.
func confirmedOnPage(perm string, f Facts, kinds []Group) bool {
	deletes := false
	for _, g := range kinds {
		if g == GroupDelete {
			deletes = true
			if !fixedList.recoverable[perm] {
				return true
			}
		} else if fixedList.groups[g] {
			return true
		}
	}
	switch {
	case fixedList.permissions[perm]:
		return true
	case f.Records < 1 || f.Records > MaxRecords:
		return true
	case f.Recoverable == No || (deletes && f.Recoverable != Yes):
		return true
	case f.Dismisses == No:
		return false
	case f.Dismisses == Yes:
		return f.Critical != No || f.Records > 1
	default:
		return true
	}
}
