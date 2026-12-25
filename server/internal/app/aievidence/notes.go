package aievidence

import (
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
)

// whyMissing says in a prompt why a part is not there.
var whyMissing = map[Reason]string{
	ReasonUnsafe:       "it could not be cleaned safely",
	ReasonLogin:        "its body is a sign-in and was removed",
	ReasonMatchRemoved: "the text the check matched is login data and was removed",
	ReasonTooLong:      "it is too long",
	ReasonCut:          "it was cut, and it is not known which place the check matched. What is not in it may be in the part you do not see",
}

// Notes are the platform's own sentences for the model about what is cut,
// left out or not shown. They hold no text of the finding. A part above the
// ceiling is not sent, so nothing is said about its cut.
func (e Evidence) Notes(ceiling aipolicy.Class) []string {
	var out []string
	for _, p := range e.Parts {
		if p.Cut && aipolicy.Allowed(p.Field, ceiling) {
			out = append(out, fmt.Sprintf("%s is a part of what is stored; %s marks the places.", p.Field, cutMark))
		}
	}
	for _, m := range e.Missing {
		if m.Reason == ReasonOtherPage {
			out = append(out, "The recorded request asks for another page than the one the finding is about.")
			continue
		}
		if why := whyMissing[m.Reason]; why != "" {
			out = append(out, fmt.Sprintf("Something of %s is not here: %s.", m.Field, why))
		}
	}
	if e.Others > 0 {
		out = append(out, fmt.Sprintf("%d more requests and answers are stored and not shown.", e.Others))
	}
	return out
}
