package audit

import "testing"

// Every action of the access review is a known one, filed with the members.
func TestAccessReviewActions(t *testing.T) {
	for _, a := range []Action{
		ActionAccessReviewStarted, ActionAccessReviewDecided,
		ActionAccessReviewFinished, ActionAccessReviewExported,
	} {
		if !a.IsValid() {
			t.Errorf("%s is not a valid action", a)
		}
		if got := a.Category(); got != "member" {
			t.Errorf("%s: category %q, want member", a, got)
		}
	}
}
