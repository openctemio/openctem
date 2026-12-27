package aicheck

import (
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
)

// Actions names what this reader can do with a check now, by the rules the
// steps themselves follow. The steps check again.
func Actions(s *aicheckdom.Stored, c Caller) (out []string) {
	if c.ByAutomation {
		return nil
	}
	over := s.State == aicheckdom.StateDone || s.State == aicheckdom.StateStopped
	fits := func(step func(*aicheckdom.Check) error) bool {
		x := s.Check
		return step(&x) == nil
	}
	runner := runs(s, c)
	for _, a := range []struct {
		name string
		may  bool
	}{
		// SECURITY: offered without a limit, which is typed where the button is.
		// The step itself refuses until there is one (Checks.Start).
		{"start", runner && s.State == aicheckdom.StateReady},
		{"run", runner && fits((*aicheckdom.Check).Run)},
		{"enlarge", runner && fits((*aicheckdom.Check).EnlargeTrial)},
		{"suspend", (s.Held == "" || s.ContinuesByItself()) && !over},
		{"reactivate", runner && s.Held != "" && !over},
		{"cancel", !over},
		{"claim", c.Admin && (s.Held == aicheckdom.HeldNoAccess || s.Held == aicheckdom.HeldNotOpened) && !over},
		{"change", runner},
		{"judge", runner && s.TrialLeft > 0 && !over},
	} {
		if a.may && c.MayAsk {
			out = append(out, a.name)
		}
	}
	decidable := s.State == aicheckdom.StateReview || s.State == aicheckdom.StateRunning || over
	if c.MayDecide && s.Prepare && decidable {
		out = append(out, "decide")
	}
	return out
}
